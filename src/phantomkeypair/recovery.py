"""Keystore plane crypto core for Phantom-style Solana vault files.

A vault is a small JSON document holding a KDF descriptor, a nonce and the
ciphertext of a 64 byte ed25519 keypair (32 byte secret seed followed by the
32 byte public key).  Everything here is implemented with the Python standard
library only: PBKDF2-HMAC-SHA256 key derivation, a SHA-256 counter mode stream
cipher and an HMAC-SHA256 integrity tag.
"""

import base64
import hashlib
import hmac
import json
import struct

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

VAULT_VERSION = 1
KEYPAIR_SIZE = 64
SEED_SIZE = 32
DEFAULT_ITERATIONS = 20000
MIN_ITERATIONS = 1000
MAX_ITERATIONS = 5000000
SALT_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 32


class VaultError(Exception):
    """Raised when a vault cannot be parsed, decrypted or verified."""


class WrongPasswordError(VaultError):
    """Raised when the supplied passphrase fails the integrity check."""


class KeystoreFormatError(VaultError):
    """Raised when a keystore payload is structurally invalid."""


def b58encode(payload):
    """Encode raw bytes with the Bitcoin/Solana base58 alphabet."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("b58encode expects bytes")
    data = bytes(payload)
    if not data:
        return ""
    number = int.from_bytes(data, "big")
    out = []
    while number > 0:
        number, remainder = divmod(number, 58)
        out.append(BASE58_ALPHABET[remainder])
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + "".join(reversed(out))


def b58decode(text):
