"""Chunked hybrid encryption for large blobs (wire format MQC1).

The PQC KEM runs once per blob; its shared secret seeds a key schedule:

    file_key || commit_key = HKDF-SHA-512(ss, salt=SHA-256(header),
                                          info=label || header)
    chunk_key_i = HKDF-SHA-256(file_key, salt=nonce_prefix,
                               info="MS-PQV-v1|stream|chunk-key|" || i_be64)
    nonce_i     = nonce_prefix || i_be (32-bit for GCM, 64-bit for XChaCha)
    AAD_i       = header || i_be64 || final_flag

Each chunk gets an independent AEAD key and nonce, so bulk throughput stays
close to raw AEAD speed and the per-blob PQC overhead is paid only once.
Truncation, reordering and appended chunks are rejected (commitment + final
flag + chunk index binding).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import aead
from .envelope import DEFAULT_SUITE, SUITES
from .errors import DecryptionError, InvalidFormat, decryption_error
from .kdf import derive_material, split_okm
from .kem import (
    CIPHERTEXT_LEN,
    HybridKEM,
    encapsulate_to,
    join_ciphertext,
    parse_public_blob,
    split_ciphertext,
)

CHUNK_MAGIC = b"MQC1"
STREAM_LABEL = b"MS-PQV-v1|stream|file-key|"
CHUNK_KEY_INFO = b"MS-PQV-v1|stream|chunk-key|"

DEFAULT_CHUNK_SIZE = 1024 * 1024
MIN_CHUNK_SIZE = 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
MAX_CHUNKS = 1 << 32  # AES-GCM chunk counter is 32 bits

_PREFIX_LEN = {
    aead.AEAD_AES256_GCM: 8,              # 8-byte prefix + 4-byte counter = 12-byte nonce
    aead.AEAD_XCHACHA20_POLY1305: 16,     # 16-byte prefix + 8-byte counter = 24-byte nonce
}
_COUNTER_FMT = {aead.AEAD_AES256_GCM: ">I", aead.AEAD_XCHACHA20_POLY1305: ">Q"}
_HEADER_FIXED = 4 + 1 + 1 + 8 + 32 + 2 + 1 + 4 + 32  # without ct_M and prefix


def _chunk_nonce(prefix: bytes, alg: int, index: int) -> bytes:
    return prefix + struct.pack(_COUNTER_FMT[alg], index)


def _chunk_key(file_key: bytes, prefix: bytes, index: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=prefix,
        info=CHUNK_KEY_INFO + struct.pack(">Q", index),
    ).derive(file_key)


def _chunk_aad(header: bytes, index: int, final: bool) -> bytes:
    return header + struct.pack(">Q", index) + bytes((1 if final else 0,))


def _encode_stream_header(
    suite: int,
    rid: bytes,
    ct_x: bytes,
    ct_m: bytes,
    prefix: bytes,
    chunk_size: int,
    aad_hash: bytes,
) -> bytes:
    return (
        CHUNK_MAGIC
        + bytes((suite, 0))
        + rid
        + ct_x
        + struct.pack(">H", len(ct_m))
        + ct_m
        + bytes((len(prefix),))
        + prefix
        + struct.pack(">I", chunk_size)
        + aad_hash
    )


def _parse_stream_header(blob: bytes) -> tuple[int, bytes, bytes, bytes, bytes, int, bytes, int]:
    """Returns (suite, rid, ct_x, ct_m, prefix, chunk_size, aad_hash, header_end)."""
    if len(blob) < _HEADER_FIXED:
        raise InvalidFormat("stream blob too short")
    if blob[:4] != CHUNK_MAGIC:
        raise InvalidFormat("bad stream magic")
    suite, flags = blob[4], blob[5]
    if suite not in SUITES or flags != 0:
        raise InvalidFormat("unknown suite or flags")
    family, aead_alg = SUITES[suite]

    pos = 6
    rid = blob[pos:pos + 8]
    pos += 8
    ct_x = blob[pos:pos + 32]
    pos += 32
    (ct_m_len,) = struct.unpack_from(">H", blob, pos)
    pos += 2
    if ct_m_len != CIPHERTEXT_LEN[family] - 32:
        raise InvalidFormat("invalid KEM ciphertext length")
    if len(blob) < pos + ct_m_len + 1:
        raise InvalidFormat("truncated stream header")
    ct_m = blob[pos:pos + ct_m_len]
    pos += ct_m_len

    prefix_len = blob[pos]
    pos += 1
    if prefix_len != _PREFIX_LEN[aead_alg]:
        raise InvalidFormat("invalid nonce prefix length")
    if len(blob) < pos + prefix_len + 4 + 32:
        raise InvalidFormat("truncated stream header")
    prefix = blob[pos:pos + prefix_len]
    pos += prefix_len

    (chunk_size,) = struct.unpack_from(">I", blob, pos)
    pos += 4
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise InvalidFormat("chunk_size outside supported range")
    aad_hash = blob[pos:pos + 32]
    pos += 32
    return suite, rid, ct_x, ct_m, prefix, chunk_size, aad_hash, pos


def stream_overhead(suite: int) -> int:
    """Fixed per-blob overhead of the chunked format (excluding per-chunk 20 B)."""
    family, aead_alg = SUITES[suite]
    return _HEADER_FIXED + (CIPHERTEXT_LEN[family] - 32) + _PREFIX_LEN[aead_alg] + 32


def seal_chunks(
    recipient_public: bytes,
    data: bytes,
    *,
    aad: bytes = b"",
    suite: int = DEFAULT_SUITE,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> bytes:
    """Encrypt a large blob in chunks, running the hybrid KEM only once."""
    if suite not in SUITES:
        raise ValueError("unknown suite")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ValueError("chunk_size outside supported range")
    recipient_public = bytes(recipient_public)
    data = bytes(data)
    aad = bytes(aad)
    family, aead_alg = SUITES[suite]
    pub_family, _ = parse_public_blob(recipient_public)
    if pub_family != family:
        raise ValueError("recipient key family does not match suite")

    n_chunks = max(1, (len(data) + chunk_size - 1) // chunk_size)
    if n_chunks > MAX_CHUNKS:
        raise ValueError("too many chunks")

    rid = hashlib.sha256(recipient_public).digest()[:8]
    _, ss, ct = encapsulate_to(recipient_public)
    ct_x, ct_m = split_ciphertext(family, ct)
    prefix = os.urandom(_PREFIX_LEN[aead_alg])
    aad_hash = hashlib.sha256(aad).digest()
    header = _encode_stream_header(suite, rid, ct_x, ct_m, prefix, chunk_size, aad_hash)

    okm = derive_material(ss, header, STREAM_LABEL, 64)
    file_key, commit_key = split_okm(okm)

    records: list[bytes] = []
    for index in range(n_chunks):
        start = index * chunk_size
        chunk = data[start:start + chunk_size]
        final = index == n_chunks - 1
        key = _chunk_key(file_key, prefix, index)
        nonce = _chunk_nonce(prefix, aead_alg, index)
        ct_chunk = aead.encrypt(aead_alg, key, nonce, chunk, _chunk_aad(header, index, final))
        records.append(struct.pack(">I", len(ct_chunk)) + ct_chunk)

    body = b"".join(records)
    commitment = hmac.new(commit_key, header + body, hashlib.sha256).digest()
    return header + body + commitment


def open_chunks(private_key: HybridKEM, blob: bytes, *, aad: bytes = b"") -> bytes:
    """Decrypt a chunked blob.  Raises DecryptionError on any failure."""
    blob = bytes(blob)
    aad = bytes(aad)
    try:
        suite, rid, ct_x, ct_m, prefix, _, aad_hash, header_end = _parse_stream_header(blob)
    except InvalidFormat:
        raise decryption_error() from None

    family, aead_alg = SUITES[suite]
    if private_key.family != family:
        raise decryption_error() from None
    if not hmac.compare_digest(rid, private_key.recipient_id()):
        raise decryption_error() from None
    if not hmac.compare_digest(aad_hash, hashlib.sha256(aad).digest()):
        raise decryption_error() from None

    header = blob[:header_end]
    rest = blob[header_end:]
    if len(rest) < 32 + 4 + 16:
        raise decryption_error() from None
    body, commitment = rest[:-32], rest[-32:]

    try:
        ss = private_key.decapsulate(join_ciphertext(family, ct_x, ct_m))
    except Exception:
        raise decryption_error() from None

    okm = derive_material(ss, header, STREAM_LABEL, 64)
    file_key, commit_key = split_okm(okm)

    expected = hmac.new(commit_key, header + body, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, commitment):
        raise decryption_error() from None

    out: list[bytes] = []
    pos = 0
    index = 0
    body_len = len(body)
    while pos < body_len:
        if index >= MAX_CHUNKS:
            raise decryption_error() from None
        if pos + 4 > body_len:
            raise decryption_error() from None
        (ct_len,) = struct.unpack_from(">I", body, pos)
        pos += 4
        if ct_len < 16 or pos + ct_len > body_len:
            raise decryption_error() from None
        chunk_ct = body[pos:pos + ct_len]
        pos += ct_len
        final = pos == body_len
        key = _chunk_key(file_key, prefix, index)
        nonce = _chunk_nonce(prefix, aead_alg, index)
        try:
            out.append(aead.decrypt(
                aead_alg, key, nonce, chunk_ct, _chunk_aad(header, index, final)
            ))
        except aead.AEADFailure:
            raise decryption_error() from None
        index += 1

    if index == 0:
        raise decryption_error() from None
    return b"".join(out)
