"""Canonical Bucket Padding for MS-PQV v1 (Section 5.4).

Hides exact plaintext lengths for small objects (vault items, notes, TOTP,
recovery bundles) with zero padding-oracle surface:
- Fixed power-of-two bucket table: 256 B ..= 65,536 B (64 KiB)
- Maximum padded plaintext: 65,532 B (64 KiB - 4-byte u32_be length prefix)
- Any plaintext > 65,532 B MUST be routed to MQC1 streaming encryption.
- Unpadding runs strictly AFTER Key Commitment and AEAD authentication succeed
  and returns the uniform DecryptionError on any malformed frame.
"""

from __future__ import annotations

import struct

from .errors import decryption_error

BUCKETS: tuple[int, ...] = (
    256,
    512,
    1024,
    2048,
    4096,
    8192,
    16384,
    32768,
    65536,
)
_BUCKET_SET = frozenset(BUCKETS)

LENGTH_PREFIX_LEN = 4
MAX_BUCKET_FRAME = BUCKETS[-1]
MAX_BUCKET_PLAINTEXT = MAX_BUCKET_FRAME - LENGTH_PREFIX_LEN  # 65,532 bytes


def minimal_bucket_for(frame_min_len: int) -> int:
    """Return the smallest canonical bucket size >= frame_min_len."""
    for size in BUCKETS:
        if size >= frame_min_len:
            return size
    raise ValueError(
        f"payload exceeds canonical bucket ceiling ({MAX_BUCKET_PLAINTEXT} B); use MQC1"
    )


def bucket_pad(plaintext: bytes) -> bytes:
    """Frame plaintext into its minimal canonical power-of-two bucket."""
    plaintext = bytes(plaintext)
    if len(plaintext) > MAX_BUCKET_PLAINTEXT:
        raise ValueError(
            f"plaintext length {len(plaintext)} exceeds MAX_BUCKET_PLAINTEXT "
            f"({MAX_BUCKET_PLAINTEXT} B); route to MQC1"
        )
    bucket_size = minimal_bucket_for(LENGTH_PREFIX_LEN + len(plaintext))
    pad_len = bucket_size - LENGTH_PREFIX_LEN - len(plaintext)
    return struct.pack(">I", len(plaintext)) + plaintext + (b"\x00" * pad_len)


def bucket_unpad(padded_frame: bytes) -> bytes:
    """Verify and strip Canonical Bucket Padding strictly post-AEAD.

    Raises the single uniform DecryptionError on any violation (non-bucket
    length, out-of-range prefix, non-minimal bucket, or non-zero padding byte).
    """
    frame = bytes(padded_frame)
    frame_len = len(frame)
    if frame_len not in _BUCKET_SET:
        raise decryption_error() from None

    (plain_len,) = struct.unpack_from(">I", frame, 0)
    if plain_len > MAX_BUCKET_PLAINTEXT:
        raise decryption_error() from None

    required = LENGTH_PREFIX_LEN + plain_len
    if required > frame_len:
        raise decryption_error() from None

    if minimal_bucket_for(required) != frame_len:
        raise decryption_error() from None

    # Constant-time scan over every padding byte without early exit.
    acc = 0
    for b in frame[required:]:
        acc |= b
    if acc != 0:
        raise decryption_error() from None

    return frame[LENGTH_PREFIX_LEN:required]
