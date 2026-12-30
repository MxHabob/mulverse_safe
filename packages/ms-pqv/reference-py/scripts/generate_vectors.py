"""Generate cross-language conformance vectors: packages/ms-pqv/vectors/ms_pqv_v1_vectors.json.

Run with:
    MS_PQV_ALLOW_TESTKIT=1 PYTHONDONTWRITEBYTECODE=1 \
        python3 packages/ms-pqv/reference-py/scripts/generate_vectors.py
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import sys
from pathlib import Path

REF_ROOT = Path(__file__).resolve().parent.parent
PKG_ROOT = REF_ROOT.parent
sys.path.insert(0, str(REF_ROOT))

os.environ["MS_PQV_ALLOW_TESTKIT"] = "1"

import ms_pqv  # noqa: E402
from ms_pqv import aead, envelope, kdf, kem, padding, password, shamir, signing, streaming, suites, testkit  # noqa: E402


def h(b: bytes) -> str:
    return b.hex()


def det_bytes(label: str, length: int) -> bytes:
    """Deterministic pseudorandom bytes derived solely for static test vectors."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"MS-PQV-V1-VECTOR|{label}|{counter}".encode("ascii")).digest()
        counter += 1
    return bytes(out[:length])


def build_vectors() -> dict:
    vectors: dict = {
        "schema": "ms-pqv-v1-conformance-vectors",
        "protocol_version": suites.PROTOCOL_VERSION,
        "notes": (
            "Deterministic symmetric/KDF/MQP1/MQC1-Sym/MQH1/key-derivation vectors "
            "MUST be reproduced byte-for-byte by every implementation. "
            "Asymmetric MQN1-KEM, MQC1-KEM, and hedged MQG1 blobs MUST open/verify "
            "cleanly across implementations, and derived MQK1/MQV1/rid/key_id MUST "
            "match byte-for-byte from seeds."
        ),
    }

    # 1. Deterministic Key Blobs (MQK1/MQD1 & MQV1/MQS1)
    xwing_seed = det_bytes("xwing-seed-1", 32)
    comp_secret = det_bytes("comp-secret-1", 96)
    kem_xwing = kem.HybridKEM(kem.FAMILY_XWING, xwing_seed)
    kem_comp = kem.HybridKEM(kem.FAMILY_COMPOSITE_MAX, comp_secret)

    sig65_ed = det_bytes("sig65-ed-seed", 32)
    sig65_ml = det_bytes("sig65-ml-seed", 32)
    sig87_ed = det_bytes("sig87-ed-seed", 32)
    sig87_ml = det_bytes("sig87-ml-seed", 32)
    signer65 = signing.HybridSigner(suites.SUITE_MQG1_ED25519_MLDSA65, sig65_ed, sig65_ml)
    signer87 = signing.HybridSigner(suites.SUITE_MQG1_ED25519_MLDSA87, sig87_ed, sig87_ml)

    vectors["keys"] = {
        "kem_xwing": {
            "family": kem.FAMILY_XWING,
            "mqd1": h(kem_xwing.secret_blob()),
            "mqk1": h(kem_xwing.public_blob()),
            "rid": h(kem_xwing.recipient_id()),
        },
        "kem_composite_max": {
            "family": kem.FAMILY_COMPOSITE_MAX,
            "mqd1": h(kem_comp.secret_blob()),
            "mqk1": h(kem_comp.public_blob()),
            "rid": h(kem_comp.recipient_id()),
        },
        "sig_mldsa65": {
            "suite_id": suites.SUITE_MQG1_ED25519_MLDSA65,
            "mqs1": h(signer65.signing_blob()),
            "mqv1": h(signer65.verification_blob()),
            "key_id": h(signer65.key_id()),
        },
        "sig_mldsa87": {
            "suite_id": suites.SUITE_MQG1_ED25519_MLDSA87,
            "mqs1": h(signer87.signing_blob()),
            "mqv1": h(signer87.verification_blob()),
            "key_id": h(signer87.key_id()),
        },
    }

    # 2. MQN1-Sym (100% deterministic byte-for-byte!)
    sym_key = det_bytes("vault-item-key", 32)
    sym_kid = det_bytes("vault-item-kid", 8)
    mqn1_sym_cases = []
    for idx, (suite_id, padded, pt, aad) in enumerate([
        (suites.SUITE_MQN1_SYM_AES256GCM, True, b'{"service":"bank","pw":"s3cr3t!"}', b"org=1|user=2|item=3|v=1"),
        (suites.SUITE_MQN1_SYM_XCHACHA20, True, b"", b"empty-padded"),
        (suites.SUITE_MQN1_SYM_AES256GCM, False, b"general-purpose-unpadded-secret", b"generic-aad"),
        (suites.SUITE_MQN1_SYM_XCHACHA20, False, det_bytes("sym-300b", 300), b""),
    ]):
        salt = det_bytes(f"mqn1-sym-salt-{idx}", 32)
        blob = testkit.deterministic_seal_sym(
            sym_key, sym_kid, pt, salt=salt, aad=aad, suite_id=suite_id, bucket_padding=padded
        )
        assert envelope.open_sym(sym_key, blob, expected_key_id=sym_kid, aad=aad) == pt
        mqn1_sym_cases.append({
            "id": f"mqn1_sym_{idx}",
            "suite_id": suite_id,
            "bucket_padding": padded,
            "sym_key": h(sym_key),
            "key_id": h(sym_kid),
            "salt": h(salt),
            "aad": h(aad),
            "plaintext": h(pt),
            "envelope": h(blob),
        })
    vectors["mqn1_sym"] = mqn1_sym_cases

    # 3. MQN1-KEM (all 4 suites, padded & unpadded)
    mqn1_kem_cases = []
    for idx, (suite_id, target_kem, padded, pt, aad) in enumerate([
        (suites.SUITE_MQN1_XWING_AES256GCM, kem_xwing, False, b"legacy-share-wrap-payload", b"legacy|plan=1"),
        (suites.SUITE_MQN1_XWING_XCHACHA20, kem_xwing, True, b"padded-xwing-payload", b"vault|share"),
        (suites.SUITE_MQN1_COMPOSITE1024_AES256GCM, kem_comp, False, b"high-assurance-composite", b"org=gov"),
        (suites.SUITE_MQN1_COMPOSITE1024_XCHACHA20, kem_comp, True, b"composite-padded", b"org=gov|padded"),
    ]):
        _, aead_alg = envelope.KEM_SUITES[suite_id]
        nonce = det_bytes(f"mqn1-kem-nonce-{idx}", aead.NONCE_LEN[aead_alg])
        blob = testkit.deterministic_seal_kem_fixed_nonce(
            target_kem.public_blob(), pt, nonce=nonce, aad=aad, suite_id=suite_id, bucket_padding=padded
        )
        assert envelope.open_kem(target_kem, blob, aad=aad) == pt
        mqn1_kem_cases.append({
            "id": f"mqn1_kem_{idx}",
            "suite_id": suite_id,
            "bucket_padding": padded,
            "mqd1": h(target_kem.secret_blob()),
            "mqk1": h(target_kem.public_blob()),
            "aad": h(aad),
            "plaintext": h(pt),
            "envelope": h(blob),
        })
    vectors["mqn1_kem"] = mqn1_kem_cases

    # 4. MQG1 (Mandatory Hybrid Signatures — both suites, all flag combos)
    mqg1_cases = []
    sig_specs = [
        ("mqg1_65_basic", signer65, b"vault-head-canonical-bytes", "vault.state.head", None, None, None, 42),
        (
            "mqg1_65_agent_full",
            signer65,
            b"device-policy-canonical-v2",
            "agent.device.policy",
            1_798_000_000,
            1_798_000_300,
            det_bytes("agent-nonce-1", 16),
            7,
        ),
        (
            "mqg1_87_rules",
            signer87,
            b"mobile-rules-canonical-v2",
            "mobile.rules.bundle",
            1_798_000_000,
            1_798_604_800,
            None,
            20261231,
        ),
        (
            "mqg1_87_legacy_manifest",
            signer87,
            b"legacy-policy-manifest-canonical",
            "legacy.policy.manifest",
            None,
            None,
            None,
            1,
        ),
    ]
    for cid, sgn, payload, domain, nb, exp, nonce, ctr in sig_specs:
        sig = sgn.sign(
            payload,
            domain_purpose=domain,
            not_before=nb,
            expires_at=exp,
            nonce=nonce,
            counter=ctr,
        )
        now_check = nb + 10 if nb is not None else None
        meta = signing.verify(
            sgn.verification_blob(),
            sig,
            payload,
            ctx=signing.VerifyContext(
                expected_domain=domain,
                now_unix=now_check,
                require_time_bounds=nb is not None,
                expected_nonce=nonce,
                min_counter=ctr,
            ),
        )
        assert meta.domain_purpose == domain
        mqg1_cases.append({
            "id": cid,
            "suite_id": sgn.suite_id,
            "mqs1": h(sgn.signing_blob()),
            "mqv1": h(sgn.verification_blob()),
            "key_id": h(sgn.key_id()),
            "domain_purpose": domain,
            "not_before": nb,
            "expires_at": exp,
            "nonce": h(nonce) if nonce is not None else None,
            "counter": ctr,
            "verify_now_unix": now_check,
            "payload": h(payload),
            "signature": h(sig),
        })
    vectors["mqg1"] = mqg1_cases

    # 5. MQP1 (Portable w/ & w/o ASK, DeviceLocal, Recovery, Printable Codes, VaultRootBundle)
    vault_id = det_bytes("vault-id-1", 16)
    vrk = det_bytes("vault-root-key-1", 32)
    bundle = password.VaultRootBundle(vault_id=vault_id, key_version=1, vault_root_key=vrk)
    bundle_bytes = bundle.encode()
    derived = password.derive_vault_keys(bundle)

    ask = det_bytes("account-secret-key-1", 32)
    dev_pepper = det_bytes("device-pepper-1", 32)
    dev_id = det_bytes("device-id-1", 16)
    unlock_sec = det_bytes("unlock-secret-1", 32)
    rec_sec = det_bytes("recovery-secret-1", 32)
    rec_id = det_bytes("recovery-id-1", 8)

    pw_str = "correct horse battery staple #2026"
    p_salt_1 = det_bytes("mqp1-salt-1", 32)
    p_salt_2 = det_bytes("mqp1-salt-2", 32)
    l_salt = det_bytes("mqp1-local-salt", 32)
    r_salt = det_bytes("mqp1-recovery-salt", 32)

    blob_portable_ask = testkit.deterministic_seal_portable(
        pw_str,
        bundle_bytes,
        salt=p_salt_1,
        account_secret_key=ask,
        aad=b"user=u1|vault=v1",
        suite_id=suites.SUITE_MQP1_PORTABLE_AES256GCM,
        profile=password.PROFILE_MOBILE_STANDARD,
        bucket_padding=True,
    )
    assert (
        password.open_portable(
            pw_str,
            blob_portable_ask,
            account_secret_key=ask,
            aad=b"user=u1|vault=v1",
            policy=suites.LocalPolicy.mulverse_vault(),
        )
        == bundle_bytes
    )

    blob_portable_no_ask = testkit.deterministic_seal_portable(
        pw_str,
        b"generic-password-backup",
        salt=p_salt_2,
        account_secret_key=None,
        aad=b"backup",
        suite_id=suites.SUITE_MQP1_PORTABLE_XCHACHA20,
        profile=password.PROFILE_MOBILE_STANDARD,
        bucket_padding=False,
    )
    assert password.open_portable(pw_str, blob_portable_no_ask, aad=b"backup") == b"generic-password-backup"

    blob_local = testkit.deterministic_seal_device_local(
        dev_pepper,
        dev_id,
        bundle_bytes,
        salt=l_salt,
        unlock_secret=unlock_sec,
        aad=b"local-device-wrap",
        suite_id=suites.SUITE_MQP1_LOCAL_AES256GCM,
        bucket_padding=True,
    )
    assert (
        password.open_device_local(
            dev_pepper,
            blob_local,
            expected_device_id=dev_id,
            unlock_secret=unlock_sec,
            aad=b"local-device-wrap",
        )
        == bundle_bytes
    )

    blob_recovery = testkit.deterministic_seal_recovery(
        rec_sec,
        rec_id,
        bundle_bytes,
        salt=r_salt,
        aad=b"recovery-kit-v1",
        suite_id=suites.SUITE_MQP1_RECOVERY_XCHACHA20,
        bucket_padding=True,
    )
    assert (
        password.open_recovery(
            rec_sec, blob_recovery, expected_recovery_id=rec_id, aad=b"recovery-kit-v1"
        )
        == bundle_bytes
    )

    vectors["mqp1"] = {
        "vault_root_bundle": {
            "vault_id": h(vault_id),
            "key_version": 1,
            "vault_root_key": h(vrk),
            "encoded": h(bundle_bytes),
            "derived_item_key": h(derived.vault_item_key),
            "derived_item_key_id": h(derived.vault_item_key_id),
            "derived_stream_key": h(derived.vault_stream_key),
            "derived_identity_mqs1": h(derived.vault_identity_signer.signing_blob()),
            "derived_identity_mqv1": h(derived.vault_identity_signer.verification_blob()),
            "derived_user_kem_mqd1": h(derived.user_kem.secret_blob()),
            "derived_user_kem_mqk1": h(derived.user_kem.public_blob()),
        },
        "printable_codes": {
            "ask_hex": h(ask),
            "ask_code": password.encode_account_secret_key(ask),
            "recovery_hex": h(rec_sec),
            "recovery_code": password.encode_recovery_secret(rec_sec),
        },
        "portable_with_ask": {
            "suite_id": suites.SUITE_MQP1_PORTABLE_AES256GCM,
            "password": pw_str,
            "account_secret_key": h(ask),
            "memory_kib": password.PROFILE_MOBILE_STANDARD.memory_kib,
            "time_cost": password.PROFILE_MOBILE_STANDARD.time_cost,
            "parallelism": password.PROFILE_MOBILE_STANDARD.parallelism,
            "salt": h(p_salt_1),
            "aad": h(b"user=u1|vault=v1"),
            "bucket_padding": True,
            "plaintext": h(bundle_bytes),
            "blob": h(blob_portable_ask),
        },
        "portable_without_ask": {
            "suite_id": suites.SUITE_MQP1_PORTABLE_XCHACHA20,
            "password": pw_str,
            "account_secret_key": None,
            "memory_kib": password.PROFILE_MOBILE_STANDARD.memory_kib,
            "time_cost": password.PROFILE_MOBILE_STANDARD.time_cost,
            "parallelism": password.PROFILE_MOBILE_STANDARD.parallelism,
            "salt": h(p_salt_2),
            "aad": h(b"backup"),
            "bucket_padding": False,
            "plaintext": h(b"generic-password-backup"),
            "blob": h(blob_portable_no_ask),
        },
        "device_local": {
            "suite_id": suites.SUITE_MQP1_LOCAL_AES256GCM,
            "device_pepper": h(dev_pepper),
            "device_id": h(dev_id),
            "unlock_secret": h(unlock_sec),
            "salt": h(l_salt),
            "aad": h(b"local-device-wrap"),
            "bucket_padding": True,
            "plaintext": h(bundle_bytes),
            "blob": h(blob_local),
        },
        "recovery": {
            "suite_id": suites.SUITE_MQP1_RECOVERY_XCHACHA20,
            "recovery_secret": h(rec_sec),
            "recovery_id": h(rec_id),
            "salt": h(r_salt),
            "aad": h(b"recovery-kit-v1"),
            "bucket_padding": True,
            "plaintext": h(bundle_bytes),
            "blob": h(blob_recovery),
        },
    }

    # 6. MQC1 (Sym deterministic byte-for-byte + KEM cross-open, 0B / exact chunk / multi-chunk)
    stream_key = derived.vault_stream_key
    stream_kid = derived.vault_item_key_id
    mqc1_sym_cases = []
    for idx, (suite_id, chunk_size, pt, aad) in enumerate([
        (suites.SUITE_MQC1_SYM_AES256GCM, 16_384, b"", b"empty-stream"),
        (suites.SUITE_MQC1_SYM_AES256GCM, 16_384, det_bytes("exact-16k", 16_384), b"exact-chunk"),
        (suites.SUITE_MQC1_SYM_XCHACHA20, 16_384, det_bytes("multi-40k", 40_000), b"multi-chunk-xchacha"),
    ]):
        sid = det_bytes(f"mqc1-sym-sid-{idx}", 16)
        ssalt = det_bytes(f"mqc1-sym-salt-{idx}", 32)
        out = io.BytesIO()
        testkit.deterministic_seal_stream_sym(
            stream_key, stream_kid, io.BytesIO(pt), out,
            stream_id=sid, salt=ssalt, aad=aad, suite_id=suite_id, chunk_size=chunk_size
        )
        ct_stream = out.getvalue()
        dec = io.BytesIO()
        streaming.open_stream_two_pass(
            stream_key, io.BytesIO(ct_stream), dec, expected_key_id=stream_kid, aad=aad
        )
        assert dec.getvalue() == pt
        mqc1_sym_cases.append({
            "id": f"mqc1_sym_{idx}",
            "suite_id": suite_id,
            "chunk_size": chunk_size,
            "sym_key": h(stream_key),
            "key_id": h(stream_kid),
            "stream_id": h(sid),
            "salt": h(ssalt),
            "aad": h(aad),
            "plaintext_sha256": h(kdf.sha256(pt)),
            "plaintext_len": len(pt),
            "plaintext": h(pt) if len(pt) <= 1024 else None,
            "plaintext_gen_label": f"exact-16k" if len(pt) == 16_384 else ("multi-40k" if len(pt) == 40_000 else None),
            "stream_blob_sha256": h(kdf.sha256(ct_stream)),
            "stream_blob": h(ct_stream) if len(ct_stream) <= 2048 else None,
        })

    # Include one full small MQC1-KEM (0 bytes + 16 KiB + 3 B -> compact hex in JSON!)
    kem_stream_pt = det_bytes("mqc1-kem-pt-20k", 20_000)
    kem_stream_out = io.BytesIO()
    testkit.deterministic_seal_stream_kem(
        kem_xwing.public_blob(),
        io.BytesIO(kem_stream_pt),
        kem_stream_out,
        stream_id=det_bytes("mqc1-kem-sid", 16),
        aad=b"pcap-archive-1",
        suite_id=suites.SUITE_MQC1_XWING_AES256GCM,
        chunk_size=16_384,
    )
    kem_stream_blob = kem_stream_out.getvalue()
    dec_kem = io.BytesIO()
    streaming.open_stream_two_pass(
        kem_xwing, io.BytesIO(kem_stream_blob), dec_kem, aad=b"pcap-archive-1"
    )
    assert dec_kem.getvalue() == kem_stream_pt

    vectors["mqc1"] = {
        "sym_cases": mqc1_sym_cases,
        "kem_case": {
            "id": "mqc1_kem_xwing_20k",
            "suite_id": suites.SUITE_MQC1_XWING_AES256GCM,
            "chunk_size": 16_384,
            "mqd1": h(kem_xwing.secret_blob()),
            "mqk1": h(kem_xwing.public_blob()),
            "aad": h(b"pcap-archive-1"),
            "plaintext_len": len(kem_stream_pt),
            "plaintext_sha256": h(kdf.sha256(kem_stream_pt)),
            "stream_blob": h(kem_stream_blob),
        },
    }

    # 7. MQH1 Constant-Time Shamir GF(256) (2-of-3)
    legacy_secret = det_bytes("legacy-secret-32b", 32)
    share_id = det_bytes("legacy-share-id", 16)
    coeffs = det_bytes("legacy-shamir-coeffs", 32)  # threshold - 1 == 1 coeff per byte
    shares = testkit.deterministic_split_secret(
        legacy_secret, threshold=2, total_shares=3, share_id=share_id, coeffs=coeffs
    )
    assert shamir.combine_shares([shares[0], shares[1]]) == legacy_secret
    assert shamir.combine_shares([shares[0], shares[2]]) == legacy_secret
    assert shamir.combine_shares([shares[1], shares[2]]) == legacy_secret
    vectors["mqh1_shamir"] = {
        "threshold": 2,
        "total_shares": 3,
        "secret": h(legacy_secret),
        "share_id": h(share_id),
        "coeffs": h(coeffs),
        "shares": [
            {
                "index": idx + 1,
                "mqh1": h(s),
                "commitment": h(shamir.share_commitment(s)),
                "printable_code": shamir.encode_share_code(s),
            }
            for idx, s in enumerate(shares)
        ],
    }

    # 8. Negative / Attack Vectors (must fail with exact error class!)
    good_sym = bytes.fromhex(mqn1_sym_cases[0]["envelope"])
    bad_sym_trailing = good_sym + b"\x00"
    bad_sym_bitflip = bytearray(good_sym)
    bad_sym_bitflip[-1] ^= 0x01
    bad_sym_unknown_flag = bytearray(good_sym)
    struct.pack_into(">H", bad_sym_unknown_flag, 7, 0x0080)

    good_sig = bytes.fromhex(mqg1_cases[0]["signature"])
    bad_sig_ed_flip = bytearray(good_sig)
    # Flip Ed25519 signature byte while ML-DSA half remains valid
    ed_offset = len(good_sig) - (64 + 3309)
    bad_sig_ed_flip[ed_offset] ^= 0x01
    bad_sig_ml_flip = bytearray(good_sig)
    bad_sig_ml_flip[-1] ^= 0x01

    bad_argon_dos = bytearray(blob_portable_ask)
    struct.pack_into(">I", bad_argon_dos, 9, 900_000)  # > 512 MiB LocalPolicy cap
    bad_argon_sub_owasp = bytearray(blob_portable_ask)
    struct.pack_into(">I", bad_argon_sub_owasp, 9, 8_192)  # 8 MiB < 19 MiB OWASP floor

    # Truncated MQC1-Sym (remove final_chain_mac + final record)
    empty_stream = bytes.fromhex(mqc1_sym_cases[0]["stream_blob"])
    truncated_stream = empty_stream[:-32]
    trailing_stream = empty_stream + b"\x42"

    vectors["negative_vectors"] = [
        {
            "id": "neg_mqr1_reserved_magic",
            "target": "mqn1_sym",
            "blob": h(b"MQR1\x01\xff\x01\x00\x00" + b"\x00" * 64),
            "expected_error": "UnsupportedCapability",
        },
        {
            "id": "neg_mqn1_sym_trailing_byte",
            "target": "mqn1_sym",
            "blob": h(bad_sym_trailing),
            "aad": mqn1_sym_cases[0]["aad"],
            "expected_error": "DecryptionFailed",
        },
        {
            "id": "neg_mqn1_sym_commitment_flip",
            "target": "mqn1_sym",
            "blob": h(bytes(bad_sym_bitflip)),
            "aad": mqn1_sym_cases[0]["aad"],
            "expected_error": "DecryptionFailed",
        },
        {
            "id": "neg_mqn1_sym_unknown_flag",
            "target": "mqn1_sym",
            "blob": h(bytes(bad_sym_unknown_flag)),
            "aad": mqn1_sym_cases[0]["aad"],
            "expected_error": "DecryptionFailed",
        },
        {
            "id": "neg_mqn1_sym_downgrade_unpadded_under_vault_policy",
            "target": "mqn1_sym_vault_policy",
            "blob": mqn1_sym_cases[2]["envelope"],
            "aad": mqn1_sym_cases[2]["aad"],
            "expected_error": "PolicyViolation",
        },
        {
            "id": "neg_mqn1_kem_downgrade_xwing_under_high_assurance",
            "target": "mqn1_kem_high_assurance",
            "blob": mqn1_kem_cases[0]["envelope"],
            "aad": mqn1_kem_cases[0]["aad"],
            "expected_error": "PolicyViolation",
        },
        {
            "id": "neg_mqg1_ed25519_forged_mldsa_valid",
            "target": "mqg1",
            "case_ref": "mqg1_65_basic",
            "signature": h(bytes(bad_sig_ed_flip)),
            "expected_error": "InvalidSignature",
        },
        {
            "id": "neg_mqg1_mldsa_forged_ed25519_valid",
            "target": "mqg1",
            "case_ref": "mqg1_65_basic",
            "signature": h(bytes(bad_sig_ml_flip)),
            "expected_error": "InvalidSignature",
        },
        {
            "id": "neg_mqg1_downgrade_65_under_high_assurance",
            "target": "mqg1_high_assurance",
            "case_ref": "mqg1_65_basic",
            "signature": mqg1_cases[0]["signature"],
            "expected_error": "PolicyViolation",
        },
        {
            "id": "neg_mqp1_argon2_dos_memory",
            "target": "mqp1_portable",
            "blob": h(bytes(bad_argon_dos)),
            "expected_error": "PolicyViolation",
        },
        {
            "id": "neg_mqp1_argon2_below_owasp",
            "target": "mqp1_portable",
            "blob": h(bytes(bad_argon_sub_owasp)),
            "expected_error": "PolicyViolation",
        },
        {
            "id": "neg_mqp1_missing_ask_under_vault_policy",
            "target": "mqp1_portable_vault_policy",
            "blob": h(blob_portable_no_ask),
            "expected_error": "PolicyViolation",
        },
        {
            "id": "neg_mqc1_truncated_missing_chain_mac",
            "target": "mqc1_sym",
            "blob": h(truncated_stream),
            "aad": mqc1_sym_cases[0]["aad"],
            "expected_error": "DecryptionFailed",
        },
        {
            "id": "neg_mqc1_trailing_byte_after_final",
            "target": "mqc1_sym",
            "blob": h(trailing_stream),
            "aad": mqc1_sym_cases[0]["aad"],
            "expected_error": "DecryptionFailed",
        },
    ]

    return vectors


def main() -> None:
    out_path = PKG_ROOT / "vectors" / "ms_pqv_v1_vectors.json"
    data = build_vectors()
    out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
