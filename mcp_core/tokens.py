"""Scoped MCP bearer token utilities (SHA-256 hashed at rest, constant-time verify)."""

from __future__ import annotations

import hashlib
import hmac
import secrets

TOKEN_PREFIX = 'btwmcp_'


def generate_token(nbytes: int = 32) -> tuple[str, str, str]:
    """Return (plaintext_token, sha256_hex_hash, display_prefix).

    Plaintext is returned ONCE at creation time and should never be stored.
    """
    raw = secrets.token_urlsafe(nbytes)
    plaintext = f'{TOKEN_PREFIX}{raw}'
    return plaintext, hash_token(plaintext), mask_token(plaintext)


def hash_token(plaintext: str) -> str:
    if not plaintext:
        raise ValueError('Token must not be empty.')
    return hashlib.sha256(plaintext.encode('utf-8')).hexdigest()


def mask_token(plaintext: str) -> str:
    if len(plaintext) <= 14:
        return f'{TOKEN_PREFIX}***'
    return f'{plaintext[:12]}...{plaintext[-4:]}'


def verify_token_hash(plaintext: str, expected_hex_hash: str) -> bool:
    if not plaintext or not expected_hex_hash:
        return False
    candidate = hash_token(plaintext)
    return hmac.compare_digest(candidate, expected_hex_hash)


def extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header or not isinstance(auth_header, str):
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return None
    token = parts[1].strip()
    return token or None
