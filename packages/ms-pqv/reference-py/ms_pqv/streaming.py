"""MS-PQV v1 True Constant-Memory Streaming Files: MQC1 (Section 9).

- Working memory is O(1) (~64 KiB default chunk_size, strict range 16..=256 KiB):
  never loads the full plaintext or ciphertext into memory.
- Supports both MQC1-KEM (0x0501..0x0504) and MQC1-Sym (0x0505..0x0506).
- Unified HKDF-SHA-512 per-chunk key/nonce derivation, header_commitment[32],
  independent per-chunk HMAC-SHA-256 commitment[32], running 32-byte
  final_chain_mac[32] on FINAL, and strict EOF enforcement.
- Exposes ONLY two safe decryption modes:
  1) open_stream_transactional (One-Pass -> private 0600 temp file -> fsync + atomic rename)
  2) open_stream_two_pass      (Pass 1 full verify with zero output; Pass 2 release + re-verify)
- Also provides automatic vault payload handoff (> 65,532 B -> MQC1-Sym).
"""

from __future__ import annotations

import io
import os
import secrets
import struct
from pathlib import Path
from typing import BinaryIO

from . import aead
from .envelope import open_sym, seal_sym
from .errors import InvalidFormat, PolicyViolation, decryption_error
from .kdf import ct_eq, hkdf_sha512, hmac_sha256, sha256
from .kem import (
    CIPHERTEXT_LEN,
    FAMILY_COMPOSITE_MAX,
    FAMILY_XWING,
    HybridKEM,
    encapsulate_to,
    join_ciphertext,
    parse_public_blob,
    recipient_id_from_public_blob,
    split_ciphertext,
)
from .padding import MAX_BUCKET_PLAINTEXT
from .suites import (
    DEFAULT_POLICY,
    DOM_MQC1_AAD,
    DOM_MQC1_CHAIN_INIT,
    DOM_MQC1_CHUNK,
    DOM_MQC1_CHUNK_COMMIT,
    DOM_MQC1_HDR_COMMIT,
    DOM_MQC1_MASTER,
    MAGIC_MQC1,
    MAGIC_MQN1,
    PROTOCOL_VERSION,
    SUITE_MQC1_COMPOSITE1024_AES256GCM,
    SUITE_MQC1_COMPOSITE1024_XCHACHA20,
    SUITE_MQC1_SYM_AES256GCM,
    SUITE_MQC1_SYM_XCHACHA20,
    SUITE_MQC1_XWING_AES256GCM,
    SUITE_MQC1_XWING_XCHACHA20,
    SUITE_MQN1_SYM_AES256GCM,
    LocalPolicy,
    reject_if_reserved,
)

STREAM_MAGIC = MAGIC_MQC1

DEFAULT_CHUNK_SIZE = 65_536       # 64 KiB
MIN_CHUNK_SIZE = 16_384           # 16 KiB
MAX_CHUNK_SIZE = 262_144          # 256 KiB
MAX_CHUNK_INDEX = 0xFFFF_FFFE     # 2^32 - 1 chunks max

FLAG_INTERMEDIATE = 0x00
FLAG_FINAL = 0x01

DEFAULT_STREAM_KEM_SUITE = SUITE_MQC1_XWING_AES256GCM
DEFAULT_STREAM_SYM_SUITE = SUITE_MQC1_SYM_AES256GCM

STREAM_KEM_SUITES: dict[int, tuple[int, int]] = {
    SUITE_MQC1_XWING_AES256GCM: (FAMILY_XWING, aead.AEAD_AES256_GCM),
    SUITE_MQC1_XWING_XCHACHA20: (FAMILY_XWING, aead.AEAD_XCHACHA20_POLY1305),
    SUITE_MQC1_COMPOSITE1024_AES256GCM: (FAMILY_COMPOSITE_MAX, aead.AEAD_AES256_GCM),
    SUITE_MQC1_COMPOSITE1024_XCHACHA20: (FAMILY_COMPOSITE_MAX, aead.AEAD_XCHACHA20_POLY1305),
}

STREAM_SYM_SUITES: dict[int, int] = {
    SUITE_MQC1_SYM_AES256GCM: aead.AEAD_AES256_GCM,
    SUITE_MQC1_SYM_XCHACHA20: aead.AEAD_XCHACHA20_POLY1305,
}

# Common prefix: magic(4) + ver(1) + suite(2) + flags(2) + stream_id(16) + chunk_size(4) + aad_hash(32) = 61 B
_COMMON_PREFIX_LEN = 61


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read exactly n bytes from stream (zero extra copy on full read); raises InvalidFormat on short EOF."""
    if n == 0:
        return b""
    first = stream.read(n)
    if len(first) == n:
        return first
    if not first:
        raise InvalidFormat("unexpected EOF")
    buf = bytearray(first)
    while len(buf) < n:
        piece = stream.read(n - len(buf))
        if not piece:
            raise InvalidFormat("unexpected EOF")
        buf += piece
    return bytes(buf)


def _read_up_to(stream: BinaryIO, n: int) -> bytes:
    """Read up to n bytes (zero extra copy on full read)."""
    if n == 0:
        return b""
    first = stream.read(n)
    if not first or len(first) == n:
        return first
    buf = bytearray(first)
    while len(buf) < n:
        piece = stream.read(n - len(buf))
        if not piece:
            break
        buf += piece
    return bytes(buf)


def _derive_stream_master(
    ikm: bytes,
    stream_header_bytes: bytes,
) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    header_hash = sha256(stream_header_bytes)
    master = hkdf_sha512(
        ikm=ikm,
        salt=header_hash,
        info=DOM_MQC1_MASTER + stream_header_bytes,
        length=128,
    )
    return (
        header_hash,
        master[0:32],    # file_key
        master[32:64],   # header_commit_k
        master[64:96],   # chunk_commit_k
        master[96:128],  # chain_commit_k
    )


def _derive_chunk_material(
    file_key: bytes,
    header_hash: bytes,
    stream_id: bytes,
    index: int,
    final_flag: int,
    aead_alg: int,
) -> tuple[bytes, bytes, bytes]:
    nonce_len = aead.NONCE_LEN[aead_alg]
    suffix = stream_id + struct.pack(">QB", index, final_flag)
    okm = hkdf_sha512(
        ikm=file_key,
        salt=header_hash,
        info=DOM_MQC1_CHUNK + suffix,
        length=32 + nonce_len,
    )
    chunk_aad = DOM_MQC1_AAD + header_hash + suffix
    return okm[:32], okm[32:], chunk_aad


def _chunk_commit(
    chunk_commit_k: bytes,
    header_hash: bytes,
    stream_id: bytes,
    index: int,
    final_flag: int,
    ct_and_tag: bytes,
) -> bytes:
    return hmac_sha256(
        chunk_commit_k,
        DOM_MQC1_CHUNK_COMMIT
        + header_hash
        + stream_id
        + struct.pack(">QBI", index, final_flag, len(ct_and_tag))
        + ct_and_tag,
    )


def _chain_step(
    chain_commit_k: bytes,
    chain_state: bytes,
    index: int,
    final_flag: int,
    chunk_commit_tag: bytes,
) -> bytes:
    return hmac_sha256(
        chain_commit_k,
        chain_state + struct.pack(">QB", index, final_flag) + chunk_commit_tag,
    )


def _write_encrypted_chunks(
    src: BinaryIO,
    dst: BinaryIO,
    *,
    aead_alg: int,
    chunk_size: int,
    stream_id: bytes,
    header_hash: bytes,
    file_key: bytes,
    chunk_commit_k: bytes,
    chain_commit_k: bytes,
) -> int:
    """Encrypt src -> dst in O(1) (~64 KiB) memory using 1-chunk + 1-byte lookahead."""
    chain_state = sha256(DOM_MQC1_CHAIN_INIT + header_hash + stream_id)
    index = 0
    total_written = 0

    current = _read_up_to(src, chunk_size)
    while True:
        if index > MAX_CHUNK_INDEX:
            raise ValueError("MQC1 stream exceeded MAX_CHUNK_INDEX")
        if len(current) == chunk_size:
            lookahead = _read_up_to(src, 1)
            is_final = len(lookahead) == 0
        else:
            lookahead = b""
            is_final = True

        final_flag = FLAG_FINAL if is_final else FLAG_INTERMEDIATE
        chunk_key, chunk_nonce, chunk_aad = _derive_chunk_material(
            file_key, header_hash, stream_id, index, final_flag, aead_alg
        )
        ct_and_tag = aead.encrypt(aead_alg, chunk_key, chunk_nonce, current, chunk_aad)
        c_commit = _chunk_commit(
            chunk_commit_k, header_hash, stream_id, index, final_flag, ct_and_tag
        )
        chain_state = _chain_step(chain_commit_k, chain_state, index, final_flag, c_commit)

        dst.write(struct.pack(">BI", final_flag, len(ct_and_tag)))
        dst.write(ct_and_tag)
        dst.write(c_commit)
        total_written += 5 + len(ct_and_tag) + len(c_commit)
        del ct_and_tag, c_commit

        if is_final:
            dst.write(chain_state)
            total_written += len(chain_state)
            return total_written

        index += 1
        # Fill next chunk starting with the 1 lookahead byte
        del current
        rest = _read_up_to(src, chunk_size - 1)
        current = lookahead + rest
        del rest, lookahead


# ---------------------------------------------------------------------------
# Seal Streams (KEM & Sym)
# ---------------------------------------------------------------------------


def _seal_stream_kem_internal(
    recipient_public: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    aad: bytes,
    suite_id: int,
    chunk_size: int,
    stream_id_override: bytes | None = None,
) -> int:
    if suite_id not in STREAM_KEM_SUITES:
        raise ValueError("unknown MQC1-KEM suite_id")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ValueError(f"chunk_size must be in {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE}")
    recipient_public = bytes(recipient_public)
    aad = bytes(aad)
    family, aead_alg = STREAM_KEM_SUITES[suite_id]
    pub_family, _ = parse_public_blob(recipient_public)
    if pub_family != family:
        raise ValueError("recipient MQK1 family does not match MQC1 suite_id")

    stream_id = bytes(stream_id_override) if stream_id_override is not None else os.urandom(16)
    if len(stream_id) != 16:
        raise ValueError("stream_id must be 16 bytes")

    rid = recipient_id_from_public_blob(recipient_public)
    _, ss, ct_raw = encapsulate_to(recipient_public)
    ct_x, ct_m = split_ciphertext(family, ct_raw)

    stream_header = (
        STREAM_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, 0)
        + stream_id
        + struct.pack(">I", chunk_size)
        + sha256(aad)
        + rid
        + ct_x
        + struct.pack(">H", len(ct_m))
        + ct_m
    )
    header_hash, file_key, hdr_ck, chunk_ck, chain_ck = _derive_stream_master(ss, stream_header)
    hdr_commit = hmac_sha256(hdr_ck, DOM_MQC1_HDR_COMMIT + stream_header)

    dst.write(stream_header)
    dst.write(hdr_commit)
    body_bytes = _write_encrypted_chunks(
        src,
        dst,
        aead_alg=aead_alg,
        chunk_size=chunk_size,
        stream_id=stream_id,
        header_hash=header_hash,
        file_key=file_key,
        chunk_commit_k=chunk_ck,
        chain_commit_k=chain_ck,
    )
    return len(stream_header) + len(hdr_commit) + body_bytes


def seal_stream_kem(
    recipient_public: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    aad: bytes = b"",
    suite_id: int = DEFAULT_STREAM_KEM_SUITE,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> int:
    """Encrypt src -> dst in O(1) memory (~64 KiB) to an MQK1 public key."""
    return _seal_stream_kem_internal(
        recipient_public,
        src,
        dst,
        aad=aad,
        suite_id=suite_id,
        chunk_size=chunk_size,
        stream_id_override=None,
    )


def _seal_stream_sym_internal(
    sym_key: bytes,
    key_id: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    aad: bytes,
    suite_id: int,
    chunk_size: int,
    stream_id_override: bytes | None = None,
    salt_override: bytes | None = None,
) -> int:
    if suite_id not in STREAM_SYM_SUITES:
        raise ValueError("unknown MQC1-Sym suite_id")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ValueError(f"chunk_size must be in {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE}")
    sym_key = bytes(sym_key)
    key_id = bytes(key_id)
    aad = bytes(aad)
    if len(sym_key) != 32:
        raise ValueError("sym_key must be 32 bytes")
    if len(key_id) != 8:
        raise ValueError("key_id must be 8 bytes")

    aead_alg = STREAM_SYM_SUITES[suite_id]
    stream_id = bytes(stream_id_override) if stream_id_override is not None else os.urandom(16)
    stream_salt = bytes(salt_override) if salt_override is not None else os.urandom(32)
    if len(stream_id) != 16 or len(stream_salt) != 32:
        raise ValueError("invalid stream_id or stream_salt length")

    stream_header = (
        STREAM_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, 0)
        + stream_id
        + struct.pack(">I", chunk_size)
        + sha256(aad)
        + key_id
        + stream_salt
    )
    header_hash, file_key, hdr_ck, chunk_ck, chain_ck = _derive_stream_master(
        sym_key, stream_header
    )
    hdr_commit = hmac_sha256(hdr_ck, DOM_MQC1_HDR_COMMIT + stream_header)

    dst.write(stream_header)
    dst.write(hdr_commit)
    body_bytes = _write_encrypted_chunks(
        src,
        dst,
        aead_alg=aead_alg,
        chunk_size=chunk_size,
        stream_id=stream_id,
        header_hash=header_hash,
        file_key=file_key,
        chunk_commit_k=chunk_ck,
        chain_commit_k=chain_ck,
    )
    return len(stream_header) + len(hdr_commit) + body_bytes


def seal_stream_sym(
    sym_key: bytes,
    key_id: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    aad: bytes = b"",
    suite_id: int = DEFAULT_STREAM_SYM_SUITE,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> int:
    """Encrypt src -> dst in O(1) memory (~64 KiB) under a 256-bit symmetric key."""
    return _seal_stream_sym_internal(
        sym_key,
        key_id,
        src,
        dst,
        aad=aad,
        suite_id=suite_id,
        chunk_size=chunk_size,
        stream_id_override=None,
        salt_override=None,
    )


# ---------------------------------------------------------------------------
# Internal Verified Stream Reader (O(1) Memory)
# ---------------------------------------------------------------------------


def _parse_and_verify_header(
    src: BinaryIO,
    key: HybridKEM | bytes,
    *,
    expected_key_id: bytes | None,
    aad: bytes,
    policy: LocalPolicy,
) -> tuple[int, int, bytes, bytes, bytes, bytes, bytes]:
    try:
        prefix = _read_exact(src, _COMMON_PREFIX_LEN)
    except InvalidFormat:
        raise decryption_error() from None

    reject_if_reserved(prefix[:4])
    if prefix[:4] != STREAM_MAGIC:
        raise decryption_error() from None

    version, suite_id, flags = struct.unpack_from(">BHH", prefix, 4)
    reject_if_reserved(prefix[:4], suite_id)
    if version != PROTOCOL_VERSION or flags != 0:
        raise decryption_error() from None

    stream_id = prefix[9:25]
    (chunk_size,) = struct.unpack_from(">I", prefix, 25)
    aad_hash_hdr = prefix[29:61]

    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise decryption_error() from None

    if suite_id in STREAM_KEM_SUITES:
        if suite_id not in policy.allowed_mqc1_suites:
            raise PolicyViolation(f"MQC1-KEM suite 0x{suite_id:04x} disallowed by LocalPolicy")
        if not isinstance(key, HybridKEM):
            raise decryption_error() from None
        family, aead_alg = STREAM_KEM_SUITES[suite_id]
        expected_ct_m_len = CIPHERTEXT_LEN[family] - 32
        try:
            key_prefix = _read_exact(src, 8 + 32 + 2)
            rid = key_prefix[:8]
            ct_x = key_prefix[8:40]
            (ct_m_len,) = struct.unpack_from(">H", key_prefix, 40)
            if ct_m_len != expected_ct_m_len:
                raise decryption_error() from None
            ct_m = _read_exact(src, ct_m_len)
            hdr_commit = _read_exact(src, 32)
        except InvalidFormat:
            raise decryption_error() from None

        if key.family != family or not ct_eq(rid, key.recipient_id()):
            raise decryption_error() from None
        if not ct_eq(aad_hash_hdr, sha256(bytes(aad))):
            raise decryption_error() from None

        stream_header = prefix + key_prefix + ct_m
        try:
            ikm = key.decapsulate(join_ciphertext(family, ct_x, ct_m))
        except Exception:
            raise decryption_error() from None

    elif suite_id in STREAM_SYM_SUITES:
        if suite_id not in policy.allowed_mqc1_suites:
            raise PolicyViolation(f"MQC1-Sym suite 0x{suite_id:04x} disallowed by LocalPolicy")
        if isinstance(key, HybridKEM) or len(bytes(key)) != 32:
            raise decryption_error() from None
        aead_alg = STREAM_SYM_SUITES[suite_id]
        try:
            sym_part = _read_exact(src, 8 + 32)
            hdr_commit = _read_exact(src, 32)
        except InvalidFormat:
            raise decryption_error() from None

        key_id = sym_part[:8]
        if expected_key_id is not None:
            if len(expected_key_id) != 8 or not ct_eq(key_id, bytes(expected_key_id)):
                raise decryption_error() from None
        if not ct_eq(aad_hash_hdr, sha256(bytes(aad))):
            raise decryption_error() from None

        stream_header = prefix + sym_part
        ikm = bytes(key)
    else:
        raise decryption_error() from None

    header_hash, file_key, hdr_ck, chunk_ck, chain_ck = _derive_stream_master(ikm, stream_header)
    expected_hdr_commit = hmac_sha256(hdr_ck, DOM_MQC1_HDR_COMMIT + stream_header)
    if not ct_eq(expected_hdr_commit, hdr_commit):
        raise decryption_error() from None

    return aead_alg, chunk_size, stream_id, header_hash, file_key, chunk_ck, chain_ck


def _process_stream_pass(
    src: BinaryIO,
    dst: BinaryIO | None,
    key: HybridKEM | bytes,
    *,
    expected_key_id: bytes | None,
    aad: bytes,
    policy: LocalPolicy,
    expected_header_hash: bytes | None = None,
) -> tuple[int, bytes, bytes]:
    """Single O(1)-memory pass over src; returns (plaintext_len, header_hash, final_chain_mac)."""
    (
        aead_alg,
        chunk_size,
        stream_id,
        header_hash,
        file_key,
        chunk_ck,
        chain_ck,
    ) = _parse_and_verify_header(
        src, key, expected_key_id=expected_key_id, aad=aad, policy=policy
    )
    if expected_header_hash is not None and not ct_eq(header_hash, expected_header_hash):
        raise decryption_error() from None

    chain_state = sha256(DOM_MQC1_CHAIN_INIT + header_hash + stream_id)
    index = 0
    total_plaintext = 0

    while True:
        if index > MAX_CHUNK_INDEX:
            raise decryption_error() from None
        try:
            rec_hdr = _read_exact(src, 5)
        except InvalidFormat:
            raise decryption_error() from None  # truncated before FINAL

        final_flag, ct_len = struct.unpack(">BI", rec_hdr)
        if final_flag == FLAG_INTERMEDIATE:
            if ct_len != chunk_size + aead.TAG_LEN:
                raise decryption_error() from None
        elif final_flag == FLAG_FINAL:
            if not (aead.TAG_LEN <= ct_len <= chunk_size + aead.TAG_LEN):
                raise decryption_error() from None
        else:
            raise decryption_error() from None

        try:
            ct_and_tag = _read_exact(src, ct_len)
            c_commit = _read_exact(src, 32)
        except InvalidFormat:
            raise decryption_error() from None

        expected_c_commit = _chunk_commit(
            chunk_ck, header_hash, stream_id, index, final_flag, ct_and_tag
        )
        if not ct_eq(expected_c_commit, c_commit):
            raise decryption_error() from None

        chunk_key, chunk_nonce, chunk_aad = _derive_chunk_material(
            file_key, header_hash, stream_id, index, final_flag, aead_alg
        )
        try:
            pt_chunk = aead.decrypt(aead_alg, chunk_key, chunk_nonce, ct_and_tag, chunk_aad)
        except aead.AEADFailure:
            raise decryption_error() from None

        chain_state = _chain_step(chain_ck, chain_state, index, final_flag, c_commit)

        if final_flag == FLAG_FINAL:
            try:
                final_mac = _read_exact(src, 32)
            except InvalidFormat:
                raise decryption_error() from None
            if not ct_eq(chain_state, final_mac):
                raise decryption_error() from None
            # Strict EOF check BEFORE emitting final chunk!
            if src.read(1):
                raise decryption_error() from None
            if dst is not None:
                dst.write(pt_chunk)
            total_plaintext += len(pt_chunk)
            return total_plaintext, header_hash, final_mac

        if dst is not None:
            dst.write(pt_chunk)
        total_plaintext += len(pt_chunk)

        index += 1


# ---------------------------------------------------------------------------
# Public Decryption Modes (One-Pass Transactional + Two-Pass Verify-Before-Release)
# ---------------------------------------------------------------------------


def open_stream_transactional(
    key: HybridKEM | bytes,
    src: BinaryIO,
    dest_path: str | Path,
    *,
    expected_key_id: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> int:
    """Mode 1 (One-Pass with Transactional Sink): atomic commit ONLY after FINAL+EOF.

    Writes decrypted chunks into a private 0600 temporary staging file in
    dest_path.parent, fsyncs, and atomically replaces dest_path ONLY after
    full verification. On ANY error, deletes the staging file so no partial
    or truncated plaintext ever becomes visible at dest_path.
    """
    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.mspqv.tmp.{secrets.token_hex(12)}"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            written, _, _ = _process_stream_pass(
                src,
                tmp_file,
                key,
                expected_key_id=expected_key_id,
                aad=aad,
                policy=policy,
            )
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(str(tmp_path), str(target))
        return written
    except BaseException:
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise


def open_stream_two_pass(
    key: HybridKEM | bytes,
    seekable_src: BinaryIO,
    dst: BinaryIO,
    *,
    expected_key_id: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> int:
    """Mode 2 (Two-Pass Verify-Before-Release): zero plaintext emitted until full verify.

    Pass 1 authenticates the entire stream (header, every chunk, FINAL, chain
    MAC, strict EOF) in O(1) memory while emitting zero bytes to dst.
    Pass 2 rewinds seekable_src and releases plaintext while re-verifying every
    chunk and chain MAC (protects against TOCTOU modification between passes).
    """
    if not seekable_src.seekable():
        raise ValueError("open_stream_two_pass requires a seekable source stream")
    start_pos = seekable_src.tell()

    # Pass 1: full verify only (dst=None)
    expected_len, pass1_hdr_hash, pass1_chain_mac = _process_stream_pass(
        seekable_src,
        None,
        key,
        expected_key_id=expected_key_id,
        aad=aad,
        policy=policy,
    )

    # Pass 2: rewind, pin header_hash & chain_mac against TOCTOU, re-verify, and emit
    seekable_src.seek(start_pos)
    emitted_len, pass2_hdr_hash, pass2_chain_mac = _process_stream_pass(
        seekable_src,
        dst,
        key,
        expected_key_id=expected_key_id,
        aad=aad,
        policy=policy,
        expected_header_hash=pass1_hdr_hash,
    )
    if (
        emitted_len != expected_len
        or not ct_eq(pass1_hdr_hash, pass2_hdr_hash)
        or not ct_eq(pass1_chain_mac, pass2_chain_mac)
    ):
        raise decryption_error() from None
    return emitted_len


# ---------------------------------------------------------------------------
# Automatic Vault Payload Handoff (<= 65,532 B -> MQN1-Sym, > 65,532 B -> MQC1-Sym)
# ---------------------------------------------------------------------------


def seal_vault_payload(
    item_key: bytes,
    stream_key: bytes,
    key_id: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    sym_suite_id: int = SUITE_MQN1_SYM_AES256GCM,
    stream_suite_id: int = DEFAULT_STREAM_SYM_SUITE,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> bytes:
    """Encrypt small vault payloads via MQN1-Sym (Bucket Padded) and >64 KiB via MQC1-Sym."""
    plaintext = bytes(plaintext)
    if len(plaintext) <= MAX_BUCKET_PLAINTEXT:
        return seal_sym(
            item_key,
            key_id,
            plaintext,
            aad=aad,
            suite_id=sym_suite_id,
            bucket_padding=True,
        )
    out = io.BytesIO()
    seal_stream_sym(
        stream_key,
        key_id,
        io.BytesIO(plaintext),
        out,
        aad=aad,
        suite_id=stream_suite_id,
        chunk_size=chunk_size,
    )
    return out.getvalue()


def open_vault_payload(
    item_key: bytes,
    stream_key: bytes,
    blob: bytes,
    *,
    expected_key_id: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> bytes:
    """Open a vault payload routed automatically between MQN1-Sym and MQC1-Sym."""
    blob = bytes(blob)
    if len(blob) >= 4:
        reject_if_reserved(blob[:4])
    if len(blob) < 4:
        raise decryption_error() from None
    if blob[:4] == MAGIC_MQN1:
        return open_sym(
            item_key,
            blob,
            expected_key_id=expected_key_id,
            aad=aad,
            policy=policy,
        )
    if blob[:4] == MAGIC_MQC1:
        out = io.BytesIO()
        open_stream_two_pass(
            stream_key,
            io.BytesIO(blob),
            out,
            expected_key_id=expected_key_id,
            aad=aad,
            policy=policy,
        )
        return out.getvalue()
    raise decryption_error() from None
