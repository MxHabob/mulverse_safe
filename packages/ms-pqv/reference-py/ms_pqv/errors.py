"""Exception hierarchy for the ms_pqv reference package."""


class MsPqvError(Exception):
    """Base class for all errors raised by this package."""


class InvalidFormat(MsPqvError):
    """A serialized object is malformed or violates the wire format."""


DECRYPTION_ERROR_MESSAGE = "decryption failed"


class DecryptionError(MsPqvError):
    """Authentication or decryption failed.

    Deliberately carries no detail so callers cannot build a decryption oracle
    from error messages.
    """


def decryption_error() -> DecryptionError:
    """Return the single, detail-free error used for every decryption failure."""
    return DecryptionError(DECRYPTION_ERROR_MESSAGE)


class InvalidSignature(MsPqvError):
    """Hybrid signature verification failed."""
