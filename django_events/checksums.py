"""Cryptographic hashing helpers for tamper-evident event chains.

Single source of truth shared by ``models``, ``generate_checksums``, and
``verify_checksums``. Uses SHA-512 (128 lowercase hex characters) with
explicit domain separation between consecutive chain links.
"""
from __future__ import annotations

import hashlib
import hmac

HASH_ALGORITHM = "sha512"
DIGEST_HEX_LENGTH = 128


def digest(data: str) -> str:
    """Return the SHA-512 hex digest of UTF-8 encoded *data*."""
    return hashlib.sha512(data.encode("utf-8")).hexdigest()


def chain_hash(previous: str, entry: str) -> str:
    """Link *entry* to the *previous* chain hash using SHA-512."""
    return digest(f"{previous}|{entry}")


def digests_equal(a: str, b: str) -> bool:
    """Constant-time comparison for hex digests."""
    return hmac.compare_digest(a, b)
