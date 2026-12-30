"""Comprehensive conformance, negative-attack, and memory-bound test suite for MS-PQV v1 (ms_pqv).

Run from repo root:
    bun run --cwd packages/ms-pqv test
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import tracemalloc
from pathlib import Path

import pytest

import ms_pqv
from ms_pqv import (
    DecryptionError,
    HybridKEM,
    HybridSigner,
    InvalidFormat,
    InvalidSignature,
    LocalPolicy,
    PolicyViolation,
    ShamirShare,
    UnsupportedCapability,
    VaultRootBundle,
    VerifyContext,
    aead,
    envelope,
    kdf,
    kem,
    padding,
    password,
    shamir,
    signing,
    streaming,
    suites,
    xwing,
)
from ms_pqv.errors import DECRYPTION_ERROR_MESSAGE

VECTORS_DIR = Path(__file__).resolve().parent.parent.parent / "vectors"
XWING_VECTORS = VECTORS_DIR / "xwing_v1.json"
MS_PQV_VECTORS = VECTORS_DIR / "ms_pqv_v1_vectors.json"

ALL_KEM_SUITES = sorted(suites.ALL_KEM_ENVELOPE_SUITES)
ALL_SYM_SUITES = sorted(suites.ALL_SYM_ENVELOPE_SUITES)
ALL_STREAM_KEM_SUITES = sorted(suites.ALL_MQC1_KEM_SUITES)
ALL_STREAM_SYM_SUITES = sorted(suites.ALL_MQC1_SYM_SUITES)


def _det_bytes(label: str, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"MS-PQV-V1-VECTOR|{label}|{counter}".encode("ascii")).digest()
        counter += 1
    return bytes(out[:length])


# ---------------------------------------------------------------------------
# 1. X-Wing Official Vectors (draft-connolly-cfrg-xwing-kem-11 Appendix C)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_xwing_official_vectors(idx: int) -> None:
    vectors = json.loads(XWING_VECTORS.read_text(encoding="utf-8"))
    v = vectors[idx]
    seed = bytes.fromhex(v["seed"])
    pk_vec = bytes.fromhex(v["pk"])
    ct_vec = bytes.fromhex(v["ct"])
    ss_vec = bytes.fromhex(v["ss"])

    assert xwing.public_from_seed(seed) == pk_vec
    assert xwing.decapsulate(seed, ct_vec) == ss_vec
    assert len(pk_vec) == xwing.XWING_PUBLIC_KEY_LEN == 1216
    assert len(ct_vec) == xwing.XWING_CIPHERTEXT_LEN == 1120
    assert len(ss_vec) == 32


def test_xwing_roundtrip_and_low_order_rejection() -> None:
    seed, pk = xwing.generate()
    ss1, ct = xwing.encapsulate(pk)
    assert xwing.decapsulate(seed, ct) == ss1
    # Low-order X25519 point (all zeros) in ciphertext must be rejected
    bad_ct = ct[: xwing.MLKEM_CIPHERTEXT_LEN] + (b"\x00" * 32)
    with pytest.raises(ValueError):
        xwing.decapsulate(seed, bad_ct)


# ---------------------------------------------------------------------------
# 2. Hybrid KEM (MQK1 / MQD1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,pub_len,sec_len", [
    (kem.FAMILY_XWING, 1222, 38),
    (kem.FAMILY_COMPOSITE_MAX, 1606, 102),
])
def test_kem_roundtrip_and_strict_parsing(family: int, pub_len: int, sec_len: int) -> None:
    k = HybridKEM.generate(family)
    pub = k.public_blob()
    sec = k.secret_blob()
    assert len(pub) == pub_len and pub[:5] == b"MQK1\x01"
    assert len(sec) == sec_len and sec[:5] == b"MQD1\x01"
    assert len(k.recipient_id()) == 8
    assert ms_pqv.recipient_id_from_public_blob(pub) == k.recipient_id()

    clone = HybridKEM.from_secret_blob(sec)
    assert clone.public_blob() == pub
    ss, ct = k.encapsulate()
    assert clone.decapsulate(ct) == ss

    # Tampered ciphertext yields a different shared secret (implicit rejection/combiner)
    tampered = bytearray(ct)
    tampered[7] ^= 0x01
    try:
        ss_bad = clone.decapsulate(bytes(tampered))
    except ValueError:
        ss_bad = None
    assert ss_bad != ss

    # Strict parsing rejects bad magic, bad version, trailing byte, unknown family
    for bad in (b"XXXX" + pub[4:], pub[:4] + b"\x02" + pub[5:], pub + b"\x00", pub[:-1]):
        with pytest.raises(InvalidFormat):
            kem.parse_public_blob(bad)
    for bad in (b"XXXX" + sec[4:], sec[:4] + b"\x02" + sec[5:], sec + b"\x00", sec[:-1]):
        with pytest.raises(InvalidFormat):
            kem.parse_secret_blob(bad)


# ---------------------------------------------------------------------------
# 3. Canonical Bucket Padding (Zero Padding Oracle)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pt_len,expected_bucket", [
    (0, 256),
    (1, 256),
    (251, 256),
    (252, 256),
    (253, 512),
    (508, 512),
    (509, 1024),
    (65532, 65536),
])
def test_bucket_padding_boundaries(pt_len: int, expected_bucket: int) -> None:
    pt = os.urandom(pt_len)
    padded = padding.bucket_pad(pt)
    assert len(padded) == expected_bucket
    assert padding.bucket_unpad(padded) == pt


def test_bucket_padding_rejections_are_uniform() -> None:
    with pytest.raises(ValueError):
        padding.bucket_pad(b"x" * (padding.MAX_BUCKET_PLAINTEXT + 1))

    # Non-minimal bucket: 10 bytes placed in a 512 B frame instead of 256 B
    non_minimal = struct.pack(">I", 10) + b"0123456789" + b"\x00" * (512 - 14)
    # Non-zero padding byte
    good = bytearray(padding.bucket_pad(b"hello"))
    good[-1] = 0x01
    # Length exceeds bucket size
    bad_len = struct.pack(">I", 300) + b"\x00" * 252
    # Non-bucket frame length
    bad_frame = struct.pack(">I", 5) + b"hello" + b"\x00" * 200

    for malformed in (non_minimal, bytes(good), bad_len, bad_frame, b""):
        with pytest.raises(DecryptionError) as exc:
            padding.bucket_unpad(malformed)
        assert str(exc.value) == DECRYPTION_ERROR_MESSAGE


# ---------------------------------------------------------------------------
# 4. MQN1-KEM and MQN1-Sym Envelopes
# ---------------------------------------------------------------------------


def test_mqn1_overhead_values() -> None:
    assert envelope.envelope_overhead(suites.SUITE_MQN1_XWING_AES256GCM) == 1204
    assert envelope.envelope_overhead(suites.SUITE_MQN1_XWING_XCHACHA20) == 1216
    assert envelope.envelope_overhead(suites.SUITE_MQN1_COMPOSITE1024_AES256GCM) == 1684
    assert envelope.envelope_overhead(suites.SUITE_MQN1_COMPOSITE1024_XCHACHA20) == 1696
    assert envelope.envelope_overhead(suites.SUITE_MQN1_SYM_AES256GCM) == 101
    assert envelope.envelope_overhead(suites.SUITE_MQN1_SYM_XCHACHA20) == 101


@pytest.mark.parametrize("suite_id", ALL_KEM_SUITES)
@pytest.mark.parametrize("padded", [False, True])
def test_mqn1_kem_roundtrip_and_attacks(suite_id: int, padded: bool) -> None:
    family = envelope.KEM_SUITES[suite_id][0]
    k = HybridKEM.generate(family)
    pt = os.urandom(73)
    aad = b"org=1|item=99"
    env = ms_pqv.seal_kem(k.public_blob(), pt, aad=aad, suite_id=suite_id, bucket_padding=padded)
    assert ms_pqv.open_kem(k, env, aad=aad) == pt

    info = ms_pqv.inspect_envelope(env)
    assert info["mode"] == "kem" and info["suite_id"] == suite_id and info["bucket_padded"] is padded
    if not padded:
        assert len(env) - len(pt) == envelope.envelope_overhead(suite_id)
    else:
        assert len(env) - 256 == envelope.envelope_overhead(suite_id)

    # Wrong AAD, wrong key, bit flips, trailing byte, truncation
    with pytest.raises(DecryptionError):
        ms_pqv.open_kem(k, env, aad=b"wrong-aad")
    with pytest.raises(DecryptionError):
        ms_pqv.open_kem(HybridKEM.generate(family), env, aad=aad)
    for pos in (0, 4, 5, 7, 10, 50, len(env) // 2, len(env) - 33, len(env) - 1):
        bad = bytearray(env)
        bad[pos] ^= 0x01
        with pytest.raises(DecryptionError):
            ms_pqv.open_kem(k, bytes(bad), aad=aad)
    for bad in (env + b"\x00", env[:-1], b""):
        with pytest.raises(DecryptionError):
            ms_pqv.open_kem(k, bad, aad=aad)


@pytest.mark.parametrize("suite_id", ALL_SYM_SUITES)
@pytest.mark.parametrize("padded", [False, True])
def test_mqn1_sym_roundtrip_and_attacks(suite_id: int, padded: bool) -> None:
    key = os.urandom(32)
    kid = os.urandom(8)
    pt = b"password-entry-plaintext"
    aad = b"org=a|user=b|item=c|v=1"
    env1 = ms_pqv.seal_sym(key, kid, pt, aad=aad, suite_id=suite_id, bucket_padding=padded)
    env2 = ms_pqv.seal_sym(key, kid, pt, aad=aad, suite_id=suite_id, bucket_padding=padded)
    assert env1 != env2  # fresh 256-bit salt per envelope
    assert ms_pqv.open_sym(key, env1, expected_key_id=kid, aad=aad) == pt

    with pytest.raises(DecryptionError):
        ms_pqv.open_sym(key, env1, expected_key_id=os.urandom(8), aad=aad)
    with pytest.raises(DecryptionError):
        ms_pqv.open_sym(os.urandom(32), env1, expected_key_id=kid, aad=aad)
    with pytest.raises(DecryptionError):
        ms_pqv.open_sym(key, env1, expected_key_id=kid, aad=b"wrong")
    for pos in (0, 4, 6, 8, 12, 25, 48, 52, len(env1) - 33, len(env1) - 1):
        bad = bytearray(env1)
        bad[pos] ^= 0x01
        with pytest.raises(DecryptionError):
            ms_pqv.open_sym(key, bytes(bad), expected_key_id=kid, aad=aad)
    with pytest.raises(DecryptionError):
        ms_pqv.open_sym(key, env1 + b"\x00", expected_key_id=kid, aad=aad)


def test_mqn1_policy_downgrade_and_mqr1_rejection() -> None:
    k_xwing = HybridKEM.generate(kem.FAMILY_XWING)
    env_xwing = ms_pqv.seal_kem(
        k_xwing.public_blob(), b"hi", suite_id=suites.SUITE_MQN1_XWING_AES256GCM, bucket_padding=False
    )
    with pytest.raises(PolicyViolation):
        ms_pqv.open_kem(k_xwing, env_xwing, policy=LocalPolicy.high_assurance())
    with pytest.raises(PolicyViolation):
        ms_pqv.open_kem(k_xwing, env_xwing, policy=LocalPolicy.mulverse_vault())

    key = os.urandom(32)
    env_unpadded = ms_pqv.seal_sym(key, b"\x01" * 8, b"hi", bucket_padding=False)
    with pytest.raises(PolicyViolation):
        ms_pqv.open_sym(key, env_unpadded, policy=LocalPolicy.mulverse_vault())

    # MQR1 magic and 0xFF01 suite unconditionally rejected
    with pytest.raises(UnsupportedCapability):
        ms_pqv.open_sym(key, b"MQR1\x01\xff\x01\x00\x00" + b"\x00" * 64)
    with pytest.raises(UnsupportedCapability):
        ms_pqv.open_kem(k_xwing, b"MQN1\x01\xff\x01\x00\x00" + b"\x00" * 64)


# ---------------------------------------------------------------------------
# 5. MQG1 Mandatory Hybrid Signatures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite_id", [suites.SUITE_MQG1_ED25519_MLDSA65, suites.SUITE_MQG1_ED25519_MLDSA87])
def test_mqg1_roundtrip_metadata_and_attacks(suite_id: int) -> None:
    signer = HybridSigner.generate(suite_id)
    vk = signer.verification_blob()
    sk = signer.signing_blob()
    assert len(vk) == signing.verification_blob_size(suite_id)
    assert len(sk) == signing.signing_blob_size() == 71
    assert HybridSigner.from_signing_blob(sk).verification_blob() == vk
    assert signing.key_id_from_verification_blob(vk) == signer.key_id()

    nonce = os.urandom(16)
    payload = b"canonical-policy-payload-v1"
    sig = signer.sign(
        payload,
        domain_purpose="agent.device.policy",
        not_before=1_798_000_000,
        expires_at=1_798_000_300,
        nonce=nonce,
        counter=9,
    )
    meta = ms_pqv.verify(
        vk,
        sig,
        payload,
        ctx=VerifyContext(
            expected_domain="agent.device.policy",
            now_unix=1_798_000_100,
            max_clock_skew_secs=30,
            require_time_bounds=True,
            expected_nonce=nonce,
            min_counter=9,
        ),
    )
    assert meta.suite_id == suite_id
    assert meta.key_id == signer.key_id()
    assert meta.counter == 9
    assert meta.nonce == nonce

    # Tamper Ed25519 half alone -> InvalidSignature
    _, _, _, ml_sig_len = signing._MLDSA[suite_id]
    ed_off = len(sig) - (64 + ml_sig_len)
    bad_ed = bytearray(sig)
    bad_ed[ed_off] ^= 0x01
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, bytes(bad_ed), payload, ctx=VerifyContext("agent.device.policy", now_unix=1_798_000_100))

    # Tamper ML-DSA half alone -> InvalidSignature
    bad_ml = bytearray(sig)
    bad_ml[-1] ^= 0x01
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, bytes(bad_ml), payload, ctx=VerifyContext("agent.device.policy", now_unix=1_798_000_100))

    # Wrong domain_purpose (cross-protocol replay prevention)
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, payload, ctx=VerifyContext("mobile.rules.bundle", now_unix=1_798_000_100))

    # Expired / Not-yet-valid / Missing now_unix without explicit opt-in
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, payload, ctx=VerifyContext("agent.device.policy", now_unix=1_798_000_301))
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, payload, ctx=VerifyContext("agent.device.policy", now_unix=1_797_999_999))
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, payload, ctx=VerifyContext("agent.device.policy", now_unix=None))
    # Explicit offline archival check works only with allow_unchecked_time_bounds=True
    ms_pqv.verify(
        vk, sig, payload,
        ctx=VerifyContext("agent.device.policy", now_unix=None, allow_unchecked_time_bounds=True),
    )

    # Wrong nonce / counter rollback / trailing byte
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, payload, ctx=VerifyContext("agent.device.policy", now_unix=1_798_000_100, expected_nonce=os.urandom(16)))
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, payload, ctx=VerifyContext("agent.device.policy", now_unix=1_798_000_100, min_counter=10))
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig + b"\x00", payload, ctx=VerifyContext("agent.device.policy", now_unix=1_798_000_100))


def test_mqg1_weak_ed25519_key_and_policy_downgrade_rejected() -> None:
    signer65 = HybridSigner.generate(suites.SUITE_MQG1_ED25519_MLDSA65)
    vk65 = bytearray(signer65.verification_blob())
    # Replace Ed25519 public key with each of the 8 small-order torsion points
    for weak_pt in signing._ED25519_WEAK_POINTS:
        bad_vk = bytes(vk65[:7]) + weak_pt + bytes(vk65[39:])
        with pytest.raises(InvalidFormat):
            signing.parse_verification_blob(bad_vk)

    sig = signer65.sign(b"data", domain_purpose="vault.state.head")
    with pytest.raises(PolicyViolation):
        ms_pqv.verify(
            bytes(vk65), sig, b"data",
            ctx=VerifyContext("vault.state.head"),
            policy=LocalPolicy.high_assurance(),
        )


# ---------------------------------------------------------------------------
# 6. MQP1 (Portable, DeviceLocal, Recovery, Printable Codes, VaultRootBundle)
# ---------------------------------------------------------------------------


def test_mqp1_full_vault_lifecycle_and_policies() -> None:
    bundle = VaultRootBundle(vault_id=os.urandom(16), key_version=1, vault_root_key=os.urandom(32))
    bundle_bytes = bundle.encode()
    assert VaultRootBundle.decode(bundle_bytes) == bundle

    ask = os.urandom(32)
    ask_code = ms_pqv.encode_account_secret_key(ask)
    assert ask_code.startswith("MSPQV-AK1-")
    assert ms_pqv.decode_account_secret_key(ask_code.lower().replace("-", " ")) == ask

    rec_secret = os.urandom(32)
    rec_code = ms_pqv.encode_recovery_secret(rec_secret)
    assert rec_code.startswith("MSPQV-RK1-")
    assert ms_pqv.decode_recovery_secret(rec_code) == rec_secret

    # Single-char typo & cross-prefix swap must fail checksum/prefix check
    tampered_code = rec_code[:-1] + ("A" if rec_code[-1] != "A" else "B")
    with pytest.raises(InvalidFormat):
        ms_pqv.decode_recovery_secret(tampered_code)
    with pytest.raises(InvalidFormat):
        ms_pqv.decode_recovery_secret(ask_code)

    # Portable wrap (Argon2id + ASK + Bucket Padding)
    blob_p = ms_pqv.seal_portable(
        "strong-master-passphrase",
        bundle_bytes,
        account_secret_key=ask,
        aad=b"user=1",
        profile=password.PROFILE_MOBILE_STANDARD,
        bucket_padding=True,
    )
    assert (
        ms_pqv.open_portable(
            "strong-master-passphrase",
            blob_p,
            account_secret_key=ask,
            aad=b"user=1",
            policy=LocalPolicy.mulverse_vault(),
        )
        == bundle_bytes
    )

    # Wrong password / missing ASK / wrong ASK -> uniform DecryptionError
    with pytest.raises(DecryptionError):
        ms_pqv.open_portable("wrong", blob_p, account_secret_key=ask, aad=b"user=1")
    with pytest.raises(DecryptionError):
        ms_pqv.open_portable("strong-master-passphrase", blob_p, account_secret_key=None, aad=b"user=1")
    with pytest.raises(DecryptionError):
        ms_pqv.open_portable("strong-master-passphrase", blob_p, account_secret_key=os.urandom(32), aad=b"user=1")

    # DeviceLocal wrap (OS Pepper)
    pepper = os.urandom(32)
    dev_id = os.urandom(16)
    unlock = os.urandom(32)
    blob_l = ms_pqv.seal_device_local(pepper, dev_id, bundle_bytes, unlock_secret=unlock, aad=b"dev")
    assert ms_pqv.open_device_local(pepper, blob_l, expected_device_id=dev_id, unlock_secret=unlock, aad=b"dev") == bundle_bytes
    with pytest.raises(DecryptionError):
        ms_pqv.open_device_local(os.urandom(32), blob_l, expected_device_id=dev_id, unlock_secret=unlock, aad=b"dev")

    # Recovery Kit wrap (independent of password & OS Pepper!)
    rec_id = os.urandom(8)
    blob_r = ms_pqv.seal_recovery(rec_secret, rec_id, bundle_bytes, aad=b"rec")
    recovered = VaultRootBundle.decode(
        ms_pqv.open_recovery(rec_secret, blob_r, expected_recovery_id=rec_id, aad=b"rec")
    )
    assert recovered == bundle

    # Deterministic New-Device Bootstrap key hierarchy matches exactly!
    k1 = ms_pqv.derive_vault_keys(bundle)
    k2 = ms_pqv.derive_vault_keys(recovered)
    assert k1.vault_item_key == k2.vault_item_key
    assert k1.vault_item_key_id == k2.vault_item_key_id
    assert k1.vault_stream_key == k2.vault_stream_key
    assert k1.vault_identity_signer.verification_blob() == k2.vault_identity_signer.verification_blob()
    assert k1.user_kem.public_blob() == k2.user_kem.public_blob()


def test_mqp1_owasp_floors_and_dos_caps() -> None:
    # Reject password > 1024 B or empty
    with pytest.raises(ValueError):
        ms_pqv.seal_portable("", b"x", profile=password.PROFILE_MOBILE_STANDARD)
    with pytest.raises(ValueError):
        ms_pqv.seal_portable("a" * 1025, b"x", profile=password.PROFILE_MOBILE_STANDARD)

    # Reject below OWASP floors on write
    with pytest.raises(ValueError):
        ms_pqv.seal_portable("pw", b"x", profile=password.Argon2Profile(8192, 3, 1))
    with pytest.raises(ValueError):
        ms_pqv.seal_portable("pw", b"x", profile=password.Argon2Profile(19_456, 1, 1))

    # Reject hostile DoS Argon2id header BEFORE allocation (must be instantaneous!)
    valid = bytearray(
        ms_pqv.seal_portable("pw", b"secret", profile=password.PROFILE_MOBILE_STANDARD, bucket_padding=True)
    )
    dos_blob = bytearray(valid)
    struct.pack_into(">I", dos_blob, 9, 900_000)  # > 512 MiB default cap
    with pytest.raises(PolicyViolation):
        ms_pqv.open_portable("pw", bytes(dos_blob))

    low_blob = bytearray(valid)
    struct.pack_into(">I", low_blob, 9, 8_192)  # < 19 MiB OWASP floor
    with pytest.raises(PolicyViolation):
        ms_pqv.open_portable("pw", bytes(low_blob))

    # Mulverse vault policy rejects portable blob without ASK
    with pytest.raises(PolicyViolation):
        ms_pqv.open_portable("pw", bytes(valid), policy=LocalPolicy.mulverse_vault())


# ---------------------------------------------------------------------------
# 7. MQC1 True Constant-Memory Streaming (One-Pass Transactional + Two-Pass)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite_id", ALL_STREAM_SYM_SUITES)
@pytest.mark.parametrize("size", [0, 1, 16_383, 16_384, 16_385, 40_000])
def test_mqc1_sym_one_pass_and_two_pass(tmp_path: Path, suite_id: int, size: int) -> None:
    key = os.urandom(32)
    kid = os.urandom(8)
    pt = os.urandom(size)
    aad = b"backup-stream"

    ct_buf = io.BytesIO()
    ms_pqv.seal_stream_sym(key, kid, io.BytesIO(pt), ct_buf, aad=aad, suite_id=suite_id, chunk_size=16_384)
    ct_bytes = ct_buf.getvalue()

    # Mode 1: One-Pass Transactional Sink
    dest = tmp_path / "restored.bin"
    written = ms_pqv.open_stream_transactional(key, io.BytesIO(ct_bytes), dest, expected_key_id=kid, aad=aad)
    assert written == size and dest.read_bytes() == pt

    # Mode 2: Two-Pass Verify-Before-Release
    out = io.BytesIO()
    written2 = ms_pqv.open_stream_two_pass(key, io.BytesIO(ct_bytes), out, expected_key_id=kid, aad=aad)
    assert written2 == size and out.getvalue() == pt


@pytest.mark.parametrize("suite_id", ALL_STREAM_KEM_SUITES)
def test_mqc1_kem_roundtrip(tmp_path: Path, suite_id: int) -> None:
    family = streaming.STREAM_KEM_SUITES[suite_id][0]
    k = HybridKEM.generate(family)
    pt = os.urandom(35_000)
    ct_buf = io.BytesIO()
    ms_pqv.seal_stream_kem(k.public_blob(), io.BytesIO(pt), ct_buf, aad=b"pcap", suite_id=suite_id, chunk_size=16_384)

    dest = tmp_path / "pcap.bin"
    ms_pqv.open_stream_transactional(k, io.BytesIO(ct_buf.getvalue()), dest, aad=b"pcap")
    assert dest.read_bytes() == pt


def test_mqc1_truncation_reordering_splicing_trailing_and_toctou(tmp_path: Path) -> None:
    key = os.urandom(32)
    kid = os.urandom(8)
    pt = os.urandom(40_000)  # 3 chunks at 16 KiB: [16384, 16384, 7232]
    buf = io.BytesIO()
    ms_pqv.seal_stream_sym(key, kid, io.BytesIO(pt), buf, aad=b"a", chunk_size=16_384)
    raw = buf.getvalue()

    hdr_total = 101 + 32  # MQC1-Sym header + header_commitment
    rec0_len = 5 + 16_384 + 16 + 32
    rec1_len = 5 + 16_384 + 16 + 32
    rec0 = raw[hdr_total : hdr_total + rec0_len]
    rec1 = raw[hdr_total + rec0_len : hdr_total + rec0_len + rec1_len]
    rec2_and_mac = raw[hdr_total + rec0_len + rec1_len :]
    header_block = raw[:hdr_total]

    # Build a second valid stream under the SAME key to test cross-stream splicing
    buf2 = io.BytesIO()
    ms_pqv.seal_stream_sym(key, kid, io.BytesIO(os.urandom(40_000)), buf2, aad=b"a", chunk_size=16_384)
    raw2 = buf2.getvalue()
    other_rec1 = raw2[hdr_total + rec0_len : hdr_total + rec0_len + rec1_len]

    attacks = [
        header_block + rec0 + rec1,                           # truncated before FINAL
        raw[:-32],                                            # missing final_chain_mac
        raw + b"\x00",                                        # trailing byte after EOF
        header_block + rec1 + rec0 + rec2_and_mac,            # reordered chunks
        header_block + rec0 + rec0 + rec2_and_mac,            # duplicated chunk
        header_block + rec0 + other_rec1 + rec2_and_mac,      # cross-stream splice
    ]

    dest = tmp_path / "never_created.bin"
    for attack in attacks:
        # Mode 1: One-Pass Transactional must NOT create dest or leave temp files
        with pytest.raises(DecryptionError):
            ms_pqv.open_stream_transactional(key, io.BytesIO(attack), dest, expected_key_id=kid, aad=b"a")
        assert not dest.exists()
        assert list(tmp_path.iterdir()) == []

        # Mode 2: Two-Pass must emit ZERO bytes to dst on failure
        sink = io.BytesIO()
        with pytest.raises(DecryptionError):
            ms_pqv.open_stream_two_pass(key, io.BytesIO(attack), sink, expected_key_id=kid, aad=b"a")
        assert sink.getvalue() == b""

    # Simulate TOCTOU swap between Pass 1 and Pass 2 in Two-Pass mode
    class SwappingStream(io.BytesIO):
        def __init__(self, first: bytes, second: bytes):
            super().__init__(first)
            self._second = second
            self._rewound = False

        def seek(self, offset: int, whence: int = 0) -> int:
            if not self._rewound:
                self._rewound = True
                self.seek(0)
                self.truncate(0)
                self.write(self._second)
            return super().seek(offset, whence)

    swapping = SwappingStream(raw, raw2)
    with pytest.raises(DecryptionError):
        ms_pqv.open_stream_two_pass(key, swapping, io.BytesIO(), expected_key_id=kid, aad=b"a")


def test_mqc1_constant_memory_bound_and_vault_handoff(tmp_path: Path) -> None:
    # 1. Automatic vault handoff at 65,532 B boundary
    ik, sk, kid = os.urandom(32), os.urandom(32), os.urandom(8)
    at_limit = os.urandom(padding.MAX_BUCKET_PLAINTEXT)
    over_limit = os.urandom(padding.MAX_BUCKET_PLAINTEXT + 1)

    b_small = ms_pqv.seal_vault_payload(ik, sk, kid, at_limit, aad=b"item")
    b_large = ms_pqv.seal_vault_payload(ik, sk, kid, over_limit, aad=b"attach")
    assert b_small[:4] == b"MQN1"
    assert b_large[:4] == b"MQC1"
    assert ms_pqv.open_vault_payload(ik, sk, b_small, expected_key_id=kid, aad=b"item") == at_limit
    assert ms_pqv.open_vault_payload(ik, sk, b_large, expected_key_id=kid, aad=b"attach") == over_limit

    # 2. Constant-memory streaming proof on a 4 MiB file (~64 KiB chunks)
    src_file = tmp_path / "plain_4m.bin"
    enc_file = tmp_path / "enc_4m.mqc1"
    dec_file = tmp_path / "dec_4m.bin"
    chunk_pattern = os.urandom(65_536)
    with src_file.open("wb") as f:
        for _ in range(64):  # 64 * 64 KiB = 4 MiB
            f.write(chunk_pattern)

    tracemalloc.start()
    tracemalloc.reset_peak()
    with src_file.open("rb") as fin, enc_file.open("wb") as fout:
        ms_pqv.seal_stream_sym(sk, kid, fin, fout, aad=b"4m", chunk_size=65_536)
    _, seal_peak = tracemalloc.get_traced_memory()

    tracemalloc.reset_peak()
    with enc_file.open("rb") as fin:
        ms_pqv.open_stream_transactional(sk, fin, dec_file, expected_key_id=kid, aad=b"4m")
    _, open_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Working memory must remain O(1) (~64 KiB buffers), orders of magnitude below 4 MiB
    assert seal_peak < 512 * 1024, f"seal_stream buffered too much RAM: {seal_peak} B"
    assert open_peak < 512 * 1024, f"open_stream buffered too much RAM: {open_peak} B"
    assert hashlib.sha256(dec_file.read_bytes()).digest() == hashlib.sha256(src_file.read_bytes()).digest()


# ---------------------------------------------------------------------------
# 8. MQH1 Constant-Time Shamir GF(256)
# ---------------------------------------------------------------------------


def test_gf256_exhaustive_branchless_inverse_and_field_axioms() -> None:
    assert shamir.gf_inv(0) == 0
    for a in range(1, 256):
        inv = shamir.gf_inv(a)
        assert shamir.gf_mul(a, inv) == 1
        assert shamir.gf_mul(inv, a) == 1
        assert shamir.gf_mul(a, 0) == 0
        assert shamir.gf_mul(a, 1) == a
    # Distributivity sample
    for a, b, c in [(0x53, 0xCA, 0x19), (0xFF, 0x80, 0x02), (0x37, 0x91, 0xE4)]:
        assert shamir.gf_mul(a, b ^ c) == shamir.gf_mul(a, b) ^ shamir.gf_mul(a, c)


def test_mqh1_shamir_2of3_and_negative_cases() -> None:
    secret = os.urandom(32)
    shares = ms_pqv.split_secret(secret, threshold=2, total_shares=3)
    assert len(shares) == 3

    for pair in ([shares[0], shares[1]], [shares[0], shares[2]], [shares[1], shares[2]], shares):
        assert ms_pqv.combine_shares(pair) == secret

    # Printable codes & commitments
    for s in shares:
        code = ms_pqv.encode_share_code(s)
        assert code.startswith("MSPQV-SH1-")
        assert ms_pqv.decode_share_code(code) == s
        c1 = ms_pqv.share_commitment(s)
        bad_s = bytearray(s)
        bad_s[-1] ^= 0x01
        assert ms_pqv.share_commitment(bytes(bad_s)) != c1

    # Negative: insufficient, duplicate, zero index, mismatched share_id, trailing byte
    with pytest.raises(InvalidFormat):
        ms_pqv.combine_shares([shares[0]])
    with pytest.raises(InvalidFormat):
        ms_pqv.combine_shares([shares[0], shares[0]])
    bad_zero_idx = bytearray(shares[0])
    bad_zero_idx[7] = 0
    with pytest.raises(InvalidFormat):
        ShamirShare.decode(bytes(bad_zero_idx))
    other_shares = ms_pqv.split_secret(secret, threshold=2, total_shares=3)
    with pytest.raises(InvalidFormat):
        ms_pqv.combine_shares([shares[0], other_shares[1]])
    with pytest.raises(InvalidFormat):
        ShamirShare.decode(shares[0] + b"\x00")


# ---------------------------------------------------------------------------
# 9. Cross-Language Golden Conformance Vectors (ms_pqv_v1_vectors.json)
# ---------------------------------------------------------------------------


def test_conformance_vectors_positive_and_negative(monkeypatch) -> None:
    monkeypatch.setenv("MS_PQV_ALLOW_TESTKIT", "1")
    from ms_pqv import testkit

    vec = json.loads(MS_PQV_VECTORS.read_text(encoding="utf-8"))

    # Keys byte-for-byte reproduction from seeds
    for name in ("kem_xwing", "kem_composite_max"):
        kv = vec["keys"][name]
        k = HybridKEM.from_secret_blob(bytes.fromhex(kv["mqd1"]))
        assert k.public_blob().hex() == kv["mqk1"]
        assert k.recipient_id().hex() == kv["rid"]

    for name in ("sig_mldsa65", "sig_mldsa87"):
        sv = vec["keys"][name]
        s = HybridSigner.from_signing_blob(bytes.fromhex(sv["mqs1"]))
        assert s.verification_blob().hex() == sv["mqv1"]
        assert s.key_id().hex() == sv["key_id"]

    # MQN1-Sym deterministic byte-for-byte reproduction
    for case in vec["mqn1_sym"]:
        reproduced = testkit.deterministic_seal_sym(
            bytes.fromhex(case["sym_key"]),
            bytes.fromhex(case["key_id"]),
            bytes.fromhex(case["plaintext"]),
            salt=bytes.fromhex(case["salt"]),
            aad=bytes.fromhex(case["aad"]),
            suite_id=case["suite_id"],
            bucket_padding=case["bucket_padding"],
        )
        assert reproduced.hex() == case["envelope"]
        assert (
            ms_pqv.open_sym(
                bytes.fromhex(case["sym_key"]),
                reproduced,
                expected_key_id=bytes.fromhex(case["key_id"]),
                aad=bytes.fromhex(case["aad"]),
            ).hex()
            == case["plaintext"]
        )

    # MQN1-KEM open verification
    for case in vec["mqn1_kem"]:
        k = HybridKEM.from_secret_blob(bytes.fromhex(case["mqd1"]))
        assert (
            ms_pqv.open_kem(k, bytes.fromhex(case["envelope"]), aad=bytes.fromhex(case["aad"])).hex()
            == case["plaintext"]
        )

    # MQG1 verify
    sig_cases_by_id = {c["id"]: c for c in vec["mqg1"]}
    for case in vec["mqg1"]:
        meta = ms_pqv.verify(
            bytes.fromhex(case["mqv1"]),
            bytes.fromhex(case["signature"]),
            bytes.fromhex(case["payload"]),
            ctx=VerifyContext(
                expected_domain=case["domain_purpose"],
                now_unix=case["verify_now_unix"],
                require_time_bounds=case["not_before"] is not None,
                expected_nonce=bytes.fromhex(case["nonce"]) if case["nonce"] else None,
                min_counter=case["counter"],
            ),
        )
        assert meta.key_id.hex() == case["key_id"]

    # MQP1 deterministic byte-for-byte reproduction
    vrb = vec["mqp1"]["vault_root_bundle"]
    b_obj = VaultRootBundle.decode(bytes.fromhex(vrb["encoded"]))
    dk = ms_pqv.derive_vault_keys(b_obj)
    assert dk.vault_item_key.hex() == vrb["derived_item_key"]
    assert dk.vault_item_key_id.hex() == vrb["derived_item_key_id"]
    assert dk.vault_stream_key.hex() == vrb["derived_stream_key"]
    assert dk.vault_identity_signer.verification_blob().hex() == vrb["derived_identity_mqv1"]
    assert dk.user_kem.public_blob().hex() == vrb["derived_user_kem_mqk1"]

    pa = vec["mqp1"]["portable_with_ask"]
    repro_pa = testkit.deterministic_seal_portable(
        pa["password"],
        bytes.fromhex(pa["plaintext"]),
        salt=bytes.fromhex(pa["salt"]),
        account_secret_key=bytes.fromhex(pa["account_secret_key"]),
        aad=bytes.fromhex(pa["aad"]),
        suite_id=pa["suite_id"],
        profile=password.Argon2Profile(pa["memory_kib"], pa["time_cost"], pa["parallelism"]),
        bucket_padding=pa["bucket_padding"],
    )
    assert repro_pa.hex() == pa["blob"]

    # MQC1-Sym deterministic byte-for-byte reproduction
    for sc in vec["mqc1"]["sym_cases"]:
        pt = (
            bytes.fromhex(sc["plaintext"])
            if sc["plaintext"] is not None
            else _det_bytes(sc["plaintext_gen_label"], sc["plaintext_len"])
        )
        out = io.BytesIO()
        testkit.deterministic_seal_stream_sym(
            bytes.fromhex(sc["sym_key"]),
            bytes.fromhex(sc["key_id"]),
            io.BytesIO(pt),
            out,
            stream_id=bytes.fromhex(sc["stream_id"]),
            salt=bytes.fromhex(sc["salt"]),
            aad=bytes.fromhex(sc["aad"]),
            suite_id=sc["suite_id"],
            chunk_size=sc["chunk_size"],
        )
        assert kdf.sha256(out.getvalue()).hex() == sc["stream_blob_sha256"]
        if sc["stream_blob"] is not None:
            assert out.getvalue().hex() == sc["stream_blob"]

    # MQC1-KEM open verification
    kc = vec["mqc1"]["kem_case"]
    kem_k = HybridKEM.from_secret_blob(bytes.fromhex(kc["mqd1"]))
    dec_out = io.BytesIO()
    ms_pqv.open_stream_two_pass(kem_k, io.BytesIO(bytes.fromhex(kc["stream_blob"])), dec_out, aad=bytes.fromhex(kc["aad"]))
    assert kdf.sha256(dec_out.getvalue()).hex() == kc["plaintext_sha256"]

    # MQH1 Shamir deterministic byte-for-byte reproduction
    sv = vec["mqh1_shamir"]
    repro_shares = testkit.deterministic_split_secret(
        bytes.fromhex(sv["secret"]),
        threshold=sv["threshold"],
        total_shares=sv["total_shares"],
        share_id=bytes.fromhex(sv["share_id"]),
        coeffs=bytes.fromhex(sv["coeffs"]),
    )
    for got, exp in zip(repro_shares, sv["shares"]):
        assert got.hex() == exp["mqh1"]
        assert ms_pqv.share_commitment(got).hex() == exp["commitment"]
        assert ms_pqv.encode_share_code(got) == exp["printable_code"]

    # Negative attack vectors
    err_map = {
        "UnsupportedCapability": UnsupportedCapability,
        "DecryptionFailed": DecryptionError,
        "PolicyViolation": PolicyViolation,
        "InvalidSignature": InvalidSignature,
    }
    sym_key = bytes.fromhex(vec["mqn1_sym"][0]["sym_key"])
    sym_kid = bytes.fromhex(vec["mqn1_sym"][0]["key_id"])
    stream_key = bytes.fromhex(vec["mqc1"]["sym_cases"][0]["sym_key"])
    stream_kid = bytes.fromhex(vec["mqc1"]["sym_cases"][0]["key_id"])
    kem_xwing = HybridKEM.from_secret_blob(bytes.fromhex(vec["keys"]["kem_xwing"]["mqd1"]))

    for nv in vec["negative_vectors"]:
        expected_exc = err_map[nv["expected_error"]]
        target = nv["target"]
        with pytest.raises(expected_exc):
            if target == "mqn1_sym":
                ms_pqv.open_sym(
                    sym_key,
                    bytes.fromhex(nv["blob"]),
                    expected_key_id=sym_kid,
                    aad=bytes.fromhex(nv.get("aad", "")),
                )
            elif target == "mqn1_sym_vault_policy":
                ms_pqv.open_sym(
                    sym_key,
                    bytes.fromhex(nv["blob"]),
                    expected_key_id=sym_kid,
                    aad=bytes.fromhex(nv.get("aad", "")),
                    policy=LocalPolicy.mulverse_vault(),
                )
            elif target == "mqn1_kem_high_assurance":
                ms_pqv.open_kem(
                    kem_xwing,
                    bytes.fromhex(nv["blob"]),
                    aad=bytes.fromhex(nv.get("aad", "")),
                    policy=LocalPolicy.high_assurance(),
                )
            elif target in ("mqg1", "mqg1_high_assurance"):
                ref = sig_cases_by_id[nv["case_ref"]]
                pol = LocalPolicy.high_assurance() if target == "mqg1_high_assurance" else LocalPolicy.standard()
                ms_pqv.verify(
                    bytes.fromhex(ref["mqv1"]),
                    bytes.fromhex(nv["signature"]),
                    bytes.fromhex(ref["payload"]),
                    ctx=VerifyContext(expected_domain=ref["domain_purpose"], min_counter=ref["counter"]),
                    policy=pol,
                )
            elif target in ("mqp1_portable", "mqp1_portable_vault_policy"):
                pol = LocalPolicy.mulverse_vault() if target == "mqp1_portable_vault_policy" else LocalPolicy.standard()
                ms_pqv.open_portable(
                    pa["password"],
                    bytes.fromhex(nv["blob"]),
                    account_secret_key=bytes.fromhex(pa["account_secret_key"]),
                    aad=bytes.fromhex(pa["aad"]),
                    policy=pol,
                )
            elif target == "mqc1_sym":
                ms_pqv.open_stream_two_pass(
                    stream_key,
                    io.BytesIO(bytes.fromhex(nv["blob"])),
                    io.BytesIO(),
                    expected_key_id=stream_kid,
                    aad=bytes.fromhex(nv.get("aad", "")),
                )
            else:
                raise AssertionError(f"unhandled negative vector target: {target}")


# ---------------------------------------------------------------------------
# 10. Testkit Non-Production Gate & Uniform Error Surface
# ---------------------------------------------------------------------------


def test_testkit_blocked_without_env_gate(monkeypatch) -> None:
    assert "testkit" not in ms_pqv.__all__
    monkeypatch.delenv("MS_PQV_ALLOW_TESTKIT", raising=False)
    from ms_pqv import testkit

    with pytest.raises(RuntimeError):
        testkit.deterministic_seal_sym(b"\x01" * 32, b"\x02" * 8, b"x", salt=b"\x03" * 32)
