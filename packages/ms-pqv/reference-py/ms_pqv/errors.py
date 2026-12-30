"""Exception hierarchy for the MS-PQV v1 reference package (ms_pqv)."""

from __future__ import annotations


class MsPqvError(Exception):
    """Base class for all errors raised by ms_pqv."""


class InvalidFormat(MsPqvError):
    """A serialized wire object or key blob is malformed."""


class PolicyViolation(MsPqvError):
    """A valid wire object violates the caller's LocalPolicy (downgrade / constraint)."""


class UnsupportedCapability(MsPqvError):
    """A reserved or unsupported protocol capability (e.g. MQR1) was encountered."""


DECRYPTION_ERROR_MESSAGE = "decryption failed"


class DecryptionError(MsPqvError):
    """Authentication, decryption, or post-AEAD unpadding failed.

    Deliberately carries no detail so callers cannot build a decryption or
    padding oracle from error messages.
    """


def decryption_error() -> DecryptionError:
    """Return the single detail-free error used for every decryption failure."""
    return DecryptionError(DECRYPTION_ERROR_MESSAGE)


class InvalidSignature(MsPqvError):
    """Hybrid signature verification failed."""
