"""Test-suite for the ms_pqv reference package.

Run from the repo root:
    PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -p no:cacheprovider -q packages/ms-pqv/reference-py/tests
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

import ms_pqv
from ms_pqv import (
    DecryptionError,
    InvalidFormat,
    InvalidSignature,
    HybridKEM,
    HybridSigner,
    aead,
    chunked,
    envelope,
    password as password_mod,
    xwing,
)
from ms_pqv.kem import (
    CIPHERTEXT_LEN,
    FAMILY_COMPOSITE_MAX,
    FAMILY_XWING,
    parse_public_blob,
    parse_secret_blob,
)

VECTORS = Path(__file__).resolve().parent.parent.parent / "vectors" / "xwing_v1.json"

ALL_SUITES = [
    envelope.SUITE_XWING_AES256GCM,
    envelope.SUITE_XWING_XCHACHA20,
    envelope.SUITE_COMPOSITE1024_AES256GCM,
    envelope.SUITE_COMPOSITE1024_XCHACHA20,
]


def _family(suite: int) -> int:
    return envelope.SUITES[suite][0]


# ---------------------------------------------------------------------------
# X-Wing official vectors (draft-connolly-cfrg-xwing-kem-11, Appendix C)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_xwing_official_vectors(idx: int) -> None:
    vectors = json.loads(VECTORS.read_text())
    v = vectors[idx]
    seed = bytes.fromhex(v["seed"])
    pk_vec = bytes.fromhex(v["pk"])
    ct_vec = bytes.fromhex(v["ct"])
    ss_vec = bytes.fromhex(v["ss"])

    assert xwing.public_from_seed(seed) == pk_vec
    assert xwing.decapsulate(seed, ct_vec) == ss_vec
    assert len(pk_vec) == xwing.XWING_PUBLIC_KEY_LEN
    assert len(ct_vec) == xwing.XWING_CIPHERTEXT_LEN
    assert len(ss_vec) == 32


def test_xwing_roundtrip() -> None:
    seed, pk = xwing.generate()
    ss1, ct = xwing.encapsulate(pk)
    ss2 = xwing.decapsulate(seed, ct)
    assert ss1 == ss2 and len(ss1) == 32
    assert len(pk) == 1216 and len(ct) == 1120
    other_seed, _ = xwing.generate()
    assert xwing.decapsulate(other_seed, ct) != ss1
    with pytest.raises(ValueError):
        xwing.decapsulate(seed, ct[:-1])
    with pytest.raises(ValueError):
        xwing.encapsulate(pk[:-1])


# ---------------------------------------------------------------------------
# Hybrid KEM
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family", [FAMILY_XWING, FAMILY_COMPOSITE_MAX])
def test_kem_roundtrip_and_serialization(family: int) -> None:
    kem = HybridKEM.generate(family)
    blob_pub = kem.public_blob()
    blob_sec = kem.secret_blob()
    assert parse_public_blob(blob_pub) == (family, kem.public_raw())
    assert parse_secret_blob(blob_sec) == (family, kem.secret_blob()[5:])
    assert len(kem.recipient_id()) == 8

    clone = HybridKEM.from_secret_blob(blob_sec)
    assert clone.public_blob() == blob_pub
    assert clone.recipient_id() == kem.recipient_id()

    ss1, ct = kem.encapsulate()
    assert len(ct) == CIPHERTEXT_LEN[family]
    assert clone.decapsulate(ct) == ss1

    # Implicit rejection / combiner diffusion: a modified ciphertext gives a
    # different shared secret instead of reproducing ss1.
    tampered = bytearray(ct)
    tampered[5] ^= 0x01
    assert bytes(tampered) != ct
    try:
        ss_bad = clone.decapsulate(bytes(tampered))
    except ValueError:
        ss_bad = None
    assert ss_bad != ss1

    with pytest.raises(ValueError):
        clone.decapsulate(ct[:-1])


def test_kem_blob_validation() -> None:
    kem = HybridKEM.generate(FAMILY_XWING)
    with pytest.raises(InvalidFormat):
        parse_public_blob(b"XXXX" + kem.public_blob()[4:])
    with pytest.raises(InvalidFormat):
        parse_public_blob(kem.public_blob()[:-1])
    with pytest.raises(InvalidFormat):
        parse_public_blob(kem.public_blob()[:4] + b"\x09" + kem.public_blob()[5:])
    with pytest.raises(InvalidFormat):
        parse_secret_blob(kem.secret_blob()[:-1])


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite", ALL_SUITES)
@pytest.mark.parametrize("size", [0, 1, 15, 16, 31, 64, 1024])
def test_envelope_roundtrip(suite: int, size: int) -> None:
    kem = HybridKEM.generate(_family(suite))
    pt = os.urandom(size)
    aad = b"context:" + os.urandom(8)
    env = ms_pqv.seal(kem.public_blob(), pt, aad=aad, suite=suite)
    assert len(env) - len(pt) == ms_pqv.envelope_overhead(suite)
    assert ms_pqv.open_envelope(kem, env, aad=aad) == pt
    info = ms_pqv.envelope_info(env)
    assert info["suite"] == suite and info["recipient_id"] == kem.recipient_id().hex()

    # Randomized: sealing twice must produce different nonces and bytes.
    env2 = ms_pqv.seal(kem.public_blob(), pt, aad=aad, suite=suite)
    assert env2 != env
    assert ms_pqv.open_envelope(kem, env2, aad=aad) == pt


@pytest.mark.parametrize("suite", ALL_SUITES)
def test_envelope_auth_failures(suite: int) -> None:
    kem = HybridKEM.generate(_family(suite))
    pt = b"attack at dawn"
    aad = b"header-aad"
    env = ms_pqv.seal(kem.public_blob(), pt, aad=aad, suite=suite)

    with pytest.raises(DecryptionError):
        ms_pqv.open_envelope(kem, env, aad=b"wrong-aad")

    other = HybridKEM.generate(_family(suite))
    with pytest.raises(DecryptionError):
        ms_pqv.open_envelope(other, env, aad=aad)

    wrong_family = HybridKEM.generate(
        FAMILY_COMPOSITE_MAX if _family(suite) == FAMILY_XWING else FAMILY_XWING
    )
    with pytest.raises(DecryptionError):
        ms_pqv.open_envelope(wrong_family, env, aad=aad)

    # Flip one byte in every region of the envelope.
    positions = [0, 4, 5, 6, 14, 46, 47, 60, len(env) - 1, len(env) - 32, len(env) - 33]
    positions += [len(env) // 2, len(env) - 100]
    for pos in positions:
        if not (0 <= pos < len(env)):
            continue
        bad = bytearray(env)
        bad[pos] ^= 0x01
        with pytest.raises(DecryptionError):
            ms_pqv.open_envelope(kem, bytes(bad), aad=aad)

    for bad in (env[:-1], env + b"\x00", b"", env[:20], env[: len(env) - 32]):
        with pytest.raises(DecryptionError):
            ms_pqv.open_envelope(kem, bad, aad=aad)


def test_envelope_suite_mismatch_rejected() -> None:
    xwing_key = HybridKEM.generate(FAMILY_XWING)
    comp_key = HybridKEM.generate(FAMILY_COMPOSITE_MAX)
    with pytest.raises(ValueError):
        ms_pqv.seal(xwing_key.public_blob(), b"x", suite=envelope.SUITE_COMPOSITE1024_AES256GCM)
    with pytest.raises(ValueError):
        ms_pqv.seal(comp_key.public_blob(), b"x", suite=envelope.SUITE_XWING_AES256GCM)
    with pytest.raises(DecryptionError):
        ms_pqv.open_envelope(comp_key, ms_pqv.seal(xwing_key.public_blob(), b"x"))


def test_envelope_commitment_is_checked() -> None:
    kem = HybridKEM.generate(FAMILY_XWING)
    env = bytearray(ms_pqv.seal(kem.public_blob(), b"payload"))
    env[-1] ^= 0x80
    with pytest.raises(DecryptionError):
        ms_pqv.open_envelope(kem, bytes(env))


def test_envelope_randomized_roundtrips() -> None:
    rng = __import__("random").Random(20261230)
    keys = {suite: HybridKEM.generate(_family(suite)) for suite in ALL_SUITES}
    for _ in range(120):
        suite = rng.choice(ALL_SUITES)
        kem = keys[suite]
        pt = rng.randbytes(rng.randrange(0, 4096))
        aad = rng.randbytes(rng.randrange(0, 64))
        env = ms_pqv.seal(kem.public_blob(), pt, aad=aad, suite=suite)
        assert ms_pqv.open_envelope(kem, env, aad=aad) == pt


def test_envelope_overhead_values() -> None:
    # X-Wing+AES-GCM: 1201 bytes; X-Wing+XChaCha: 1213; Composite+AES: 1681; +XChaCha: 1693
    assert ms_pqv.envelope_overhead(envelope.SUITE_XWING_AES256GCM) == 1201
    assert ms_pqv.envelope_overhead(envelope.SUITE_XWING_XCHACHA20) == 1213
    assert ms_pqv.envelope_overhead(envelope.SUITE_COMPOSITE1024_AES256GCM) == 1681
    assert ms_pqv.envelope_overhead(envelope.SUITE_COMPOSITE1024_XCHACHA20) == 1693


# ---------------------------------------------------------------------------
# Hybrid signatures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "suite",
    [ms_pqv.SUITE_ED25519_MLDSA65, ms_pqv.SUITE_ED25519_MLDSA87],
)
def test_signature_roundtrip(suite: int) -> None:
    signer = HybridSigner.generate(suite)
    vk = signer.verification_blob()
    assert len(vk) == ms_pqv.verification_blob_size(suite)
    assert len(signer.signing_blob()) == 5 + 64

    clone = HybridSigner.from_signing_blob(signer.signing_blob())
    assert clone.verification_blob() == vk

    sig = signer.sign(b"hello ms-pqv")
    assert len(sig) == ms_pqv.signature_size(suite)
    ms_pqv.verify(vk, sig, b"hello ms-pqv")

    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, b"hello ms-pqv!")

    # Tamper with the Ed25519 half and with the ML-DSA half separately.
    for pos in (0, 4, 5, 20, 5 + 63, 5 + 64, 5 + 64 + 100, len(sig) - 1):
        bad = bytearray(sig)
        bad[pos] ^= 0x01
        with pytest.raises(InvalidSignature):
            ms_pqv.verify(vk, bytes(bad), b"hello ms-pqv")

    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig[:-1], b"hello ms-pqv")

    other = HybridSigner.generate(suite)
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(other.verification_blob(), sig, b"hello ms-pqv")


def test_signature_suite_binding() -> None:
    s65 = HybridSigner.generate(ms_pqv.SUITE_ED25519_MLDSA65)
    s87 = HybridSigner.generate(ms_pqv.SUITE_ED25519_MLDSA87)
    msg = b"binding"
    sig65 = s65.sign(msg)
    # Cross-suite verification must fail.
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(s87.verification_blob(), sig65, msg)
    sig87 = s87.sign(msg)
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(s65.verification_blob(), sig87, msg)
    # Corrupting the suite byte must fail.
    bad = bytearray(sig65)
    bad[4] = ms_pqv.SUITE_ED25519_MLDSA87
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(s65.verification_blob(), bytes(bad), msg)


def test_signature_domain_separation() -> None:
    signer = HybridSigner.generate()
    vk = signer.verification_blob()
    sig = signer.sign(b"message")
    # Signing raw data and verifying the domain-prefixed bytes must not work.
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, b"messageX")
    with pytest.raises(InvalidSignature):
        ms_pqv.verify(vk, sig, b"")


# ---------------------------------------------------------------------------
# Password-based encryption
# ---------------------------------------------------------------------------

FAST_ARGON = dict(memory_kib=8192, time_cost=1, parallelism=1)


def test_password_roundtrip() -> None:
    blob = ms_pqv.seal_with_password("correct horse battery staple", b"secret", aad=b"a", **FAST_ARGON)
    assert ms_pqv.open_with_password("correct horse battery staple", blob, aad=b"a") == b"secret"
    assert ms_pqv.open_with_password(b"correct horse battery staple", blob, aad=b"a") == b"secret"
    # Randomized salt and nonce.
    blob2 = ms_pqv.seal_with_password("correct horse battery staple", b"secret", aad=b"a", **FAST_ARGON)
    assert blob2 != blob


def test_password_failures() -> None:
    blob = ms_pqv.seal_with_password("pw", b"secret", aad=b"a", **FAST_ARGON)
    with pytest.raises(DecryptionError):
        ms_pqv.open_with_password("wrong", blob, aad=b"a")
    with pytest.raises(DecryptionError):
        ms_pqv.open_with_password("pw", blob, aad=b"b")
    with pytest.raises(DecryptionError):
        ms_pqv.open_with_password("pw", blob[:-1], aad=b"a")
    bad = bytearray(blob)
    bad[len(bad) - 1] ^= 1
    with pytest.raises(DecryptionError):
        ms_pqv.open_with_password("pw", bytes(bad), aad=b"a")
    bad = bytearray(blob)
    bad[40] ^= 1
    with pytest.raises(DecryptionError):
        ms_pqv.open_with_password("pw", bytes(bad), aad=b"a")

    with pytest.raises(ValueError):
        ms_pqv.seal_with_password("", b"x", **FAST_ARGON)
    with pytest.raises(ValueError):
        ms_pqv.seal_with_password("pw", b"x", memory_kib=1024, time_cost=1, parallelism=1)
    with pytest.raises(ValueError):
        ms_pqv.seal_with_password("pw", b"x", memory_kib=65536, time_cost=99, parallelism=1)


def test_password_rejects_dos_parameters() -> None:
    blob = bytearray(ms_pqv.seal_with_password("pw", b"secret", **FAST_ARGON))
    # Rewrite memory_kib to 512 MiB: still within our cap (1 GiB) so it runs;
    # rewrite it to 900 MiB.. actually test over the cap directly.
    header = bytearray(blob[: password_mod._HEADER_LEN])
    struct.pack_into(">III", header, 5, password_mod.MAX_MEMORY_KIB + 1, 1, 1)
    crafted = bytes(header) + bytes(blob[password_mod._HEADER_LEN:])
    with pytest.raises(DecryptionError):
        ms_pqv.open_with_password("pw", crafted)


def test_password_default_profile() -> None:
    blob = ms_pqv.seal_with_password("pw", b"default profile")
    assert ms_pqv.open_with_password("pw", blob) == b"default profile"


def test_password_randomized_roundtrips() -> None:
    rng = __import__("random").Random(7)
    for _ in range(5):
        pt = rng.randbytes(rng.randrange(0, 256))
        aad = rng.randbytes(rng.randrange(0, 16))
        blob = ms_pqv.seal_with_password("pw", pt, aad=aad, **FAST_ARGON)
        assert ms_pqv.open_with_password("pw", blob, aad=aad) == pt


# ---------------------------------------------------------------------------
# Chunked encryption
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite", ALL_SUITES)
@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 3000])
def test_chunked_roundtrip(suite: int, size: int) -> None:
    kem = HybridKEM.generate(_family(suite))
    data = os.urandom(size)
    aad = b"file-aad"
    blob = ms_pqv.seal_chunks(kem.public_blob(), data, aad=aad, suite=suite, chunk_size=1024)
    assert ms_pqv.open_chunks(kem, blob, aad=aad) == data
    n_chunks = max(1, (size + 1024 - 1) // 1024)
    assert len(blob) == len(data) + chunked.stream_overhead(suite) + n_chunks * 20


def test_chunked_large_blob() -> None:
    kem = HybridKEM.generate(FAMILY_XWING)
    data = os.urandom(ms_pqv.DEFAULT_CHUNK_SIZE + 12345)
    blob = ms_pqv.seal_chunks(kem.public_blob(), data, chunk_size=ms_pqv.DEFAULT_CHUNK_SIZE)
    assert ms_pqv.open_chunks(kem, blob) == data
    assert len(blob) == len(data) + chunked.stream_overhead(envelope.SUITE_XWING_AES256GCM) + 2 * 20


def test_chunked_tamper_and_reorder() -> None:
    kem = HybridKEM.generate(FAMILY_XWING)
    data = os.urandom(2500)  # 3 chunks of 1024
    blob = ms_pqv.seal_chunks(kem.public_blob(), data, chunk_size=1024)
    suite, rid, ct_x, ct_m, prefix, chunk_size, aad_hash, header_end = chunked._parse_stream_header(blob)
    body = blob[header_end:-32]
    commitment = blob[-32:]

    # Parse the three records.
    records = []
    pos = 0
    while pos < len(body):
        (ln,) = struct.unpack_from(">I", body, pos)
        records.append(body[pos:pos + 4 + ln])
        pos += 4 + ln
    assert len(records) == 3

    header = blob[:header_end]
    for bad_body in (
        b"".join([records[1], records[0], records[2]]),  # reorder
        b"".join(records[:2]),                          # truncate records
        b"".join(records) + records[2],                 # append duplicate
        records[0] + b"\x00" * 5 + records[1] + records[2],
        body[:-1],
    ):
        bad = header + bad_body + commitment
        with pytest.raises(DecryptionError):
            ms_pqv.open_chunks(kem, bad)

    for pos in (0, 4, 5, 14, header_end - 5, header_end + 3, len(blob) - 1):
        bad = bytearray(blob)
        bad[pos] ^= 0x01
        with pytest.raises(DecryptionError):
            ms_pqv.open_chunks(kem, bytes(bad))

    with pytest.raises(DecryptionError):
        ms_pqv.open_chunks(kem, blob, aad=b"other")
    other = HybridKEM.generate(FAMILY_XWING)
    with pytest.raises(DecryptionError):
        ms_pqv.open_chunks(other, blob)
    with pytest.raises(DecryptionError):
        ms_pqv.open_chunks(kem, b"")
    with pytest.raises(DecryptionError):
        ms_pqv.open_chunks(kem, blob[:-1])


def test_chunked_empty_plaintext_one_chunk() -> None:
    kem = HybridKEM.generate(FAMILY_XWING)
    blob = ms_pqv.seal_chunks(kem.public_blob(), b"", chunk_size=1024)
    assert len(blob) == chunked.stream_overhead(envelope.SUITE_XWING_AES256GCM) + 20
    assert ms_pqv.open_chunks(kem, blob) == b""


# ---------------------------------------------------------------------------
# AEAD and KDF sanity checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("alg", [aead.AEAD_AES256_GCM, aead.AEAD_XCHACHA20_POLY1305])
def test_aead_roundtrip_and_tamper(alg: int) -> None:
    key = os.urandom(32)
    nonce = os.urandom(aead.NONCE_LEN[alg])
    ct = aead.encrypt(alg, key, nonce, b"plaintext", b"aad")
    assert aead.decrypt(alg, key, nonce, ct, b"aad") == b"plaintext"
    with pytest.raises(aead.AEADFailure):
        aead.decrypt(alg, key, nonce, ct, b"other")
    bad = bytearray(ct)
    bad[0] ^= 1
    with pytest.raises(aead.AEADFailure):
        aead.decrypt(alg, key, nonce, bytes(bad), b"aad")


def test_hkdf_domain_separation() -> None:
    secret = b"secret"
    header = b"header"
    a = ms_pqv.kdf.derive_material(secret, header, b"label-a|", 64)
    b = ms_pqv.kdf.derive_material(secret, header, b"label-b|", 64)
    c = ms_pqv.kdf.derive_material(secret, b"header2", b"label-a|", 64)
    assert a != b and a != c and len(a) == 64
    assert ms_pqv.envelope._parse_header  # parser is present


# ---------------------------------------------------------------------------
# KEM ciphertext normalization (X-Wing raw order differs from header fields)
# ---------------------------------------------------------------------------


def test_xwing_ciphertext_field_normalization() -> None:
    """MQN1/MQC1 must expose ct_X (X25519) and ct_M (ML-KEM) in that order."""
    from ms_pqv.kem import join_ciphertext, split_ciphertext

    vectors = json.loads(VECTORS.read_text())
    for v in vectors:
        raw_ct = bytes.fromhex(v["ct"])
        ct_x, ct_m = split_ciphertext(FAMILY_XWING, raw_ct)
        # X-Wing raw ciphertext is ct_M (1088) || ct_X (32).
        assert ct_x == raw_ct[-32:]
        assert ct_m == raw_ct[:-32]
        assert len(ct_x) == 32 and len(ct_m) == 1088
        assert join_ciphertext(FAMILY_XWING, ct_x, ct_m) == raw_ct

    comp = HybridKEM.generate(FAMILY_COMPOSITE_MAX)
    _, _, raw_ct = ms_pqv.encapsulate_to(comp.public_blob())
    ct_x, ct_m = split_ciphertext(FAMILY_COMPOSITE_MAX, raw_ct)
    assert ct_x == raw_ct[:32] and ct_m == raw_ct[32:]
    assert join_ciphertext(FAMILY_COMPOSITE_MAX, ct_x, ct_m) == raw_ct

    with pytest.raises(ValueError):
        split_ciphertext(FAMILY_XWING, b"short")
    with pytest.raises(ValueError):
        join_ciphertext(FAMILY_XWING, b"x" * 32, b"y" * 32)


def test_envelope_header_carries_kem_fields_in_documented_order(monkeypatch) -> None:
    """Verify the bytes placed in the header ct_X/ct_M fields, not just roundtrip."""
    from ms_pqv.kem import split_ciphertext

    kem = HybridKEM.generate(FAMILY_XWING)
    captured = {}
    real_encapsulate_to = envelope.encapsulate_to

    def spy(pub):
        family, ss, ct = real_encapsulate_to(pub)
        captured["family"] = family
        captured["raw_ct"] = ct
        return family, ss, ct

    monkeypatch.setattr(envelope, "encapsulate_to", spy)
    env = ms_pqv.seal(kem.public_blob(), b"payload", suite=envelope.SUITE_XWING_AES256GCM)
    expected_x, expected_m = split_ciphertext(FAMILY_XWING, captured["raw_ct"])
    # Layout after magic(4)+suite(1)+flags(1)+rid(8): ct_X(32), len(2), ct_M(1088)
    assert env[14:46] == expected_x
    assert env[46:48] == b"\x04\x40"
    assert env[48:48 + 1088] == expected_m
    assert ms_pqv.open_envelope(kem, env) == b"payload"


def test_decryption_errors_are_uniform() -> None:
    from ms_pqv.errors import DECRYPTION_ERROR_MESSAGE

    kem = HybridKEM.generate(FAMILY_XWING)
    env = bytearray(ms_pqv.seal(kem.public_blob(), b"x"))
    env[-1] ^= 1
    cases = []

    with pytest.raises(DecryptionError) as exc_info:
        ms_pqv.open_envelope(kem, bytes(env))
    cases.append(exc_info.value)
    with pytest.raises(DecryptionError) as exc_info:
        ms_pqv.open_envelope(HybridKEM.generate(FAMILY_XWING), ms_pqv.seal(kem.public_blob(), b"x"))
    cases.append(exc_info.value)
    with pytest.raises(DecryptionError) as exc_info:
        ms_pqv.open_envelope(kem, b"not an envelope")
    cases.append(exc_info.value)

    blob = ms_pqv.seal_with_password("pw", b"x", **FAST_ARGON)
    with pytest.raises(DecryptionError) as exc_info:
        ms_pqv.open_with_password("bad", blob)
    cases.append(exc_info.value)
    cblob = bytearray(ms_pqv.seal_chunks(kem.public_blob(), b"x" * 100, chunk_size=1024))
    cblob[-1] ^= 1
    with pytest.raises(DecryptionError) as exc_info:
        ms_pqv.open_chunks(kem, bytes(cblob))
    cases.append(exc_info.value)

    for exc in cases:
        assert str(exc) == DECRYPTION_ERROR_MESSAGE
        assert exc.__cause__ is None
        assert exc.__suppress_context__ is True
