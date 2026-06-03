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
