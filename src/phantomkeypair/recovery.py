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
    """Decode a base58 string back to raw bytes."""
    if not isinstance(text, str):
        raise TypeError("b58decode expects str")
    number = 0
    for char in text:
        index = BASE58_ALPHABET.find(char)
        if index < 0:
            raise ValueError("invalid base58 character: %r" % (char,))
        number = number * 58 + index
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading + body


def _b64encode(raw):
    return base64.b64encode(raw).decode("ascii")


def _b64decode(text, field):
    if not isinstance(text, str):
        raise KeystoreFormatError("field %s must be a base64 string" % field)
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise KeystoreFormatError("field %s is not valid base64" % field) from exc


def _keystream(enc_key, nonce, length):
    """Expand (enc_key, nonce) into `length` bytes of counter mode keystream."""
    blocks = []
    counter = 0
    while sum(len(block) for block in blocks) < length:
        blocks.append(
            hashlib.sha256(enc_key + nonce + struct.pack(">Q", counter)).digest()
        )
        counter += 1
    return b"".join(blocks)[:length]


def _xor_stream(data, enc_key, nonce):
    stream = _keystream(enc_key, nonce, len(data))
    return bytes(left ^ right for left, right in zip(data, stream))


def _derive_keys(passphrase, salt, iterations):
    """Derive the encryption key and the integrity key from the passphrase."""
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be a string")
    if iterations < MIN_ITERATIONS or iterations > MAX_ITERATIONS:
        raise KeystoreFormatError(
            "kdf iterations must be between %d and %d" % (MIN_ITERATIONS, MAX_ITERATIONS)
        )
    material = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64
    )
    return material[:32], material[32:]


def _integrity_tag(mac_key, nonce, ciphertext):
    return hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()


def _check_keypair_shape(keypair):
    if not isinstance(keypair, (bytes, bytearray)):
        raise KeystoreFormatError("keypair payload must be bytes")
    if len(keypair) != KEYPAIR_SIZE:
        raise KeystoreFormatError(
            "keypair payload must be %d bytes, got %d" % (KEYPAIR_SIZE, len(keypair))
        )
    return bytes(keypair)


def encrypt_vault(keypair, passphrase, iterations=DEFAULT_ITERATIONS, salt=None, nonce=None):
    """Seal a 64 byte keypair into a vault dictionary."""
    payload = _check_keypair_shape(keypair)
    if salt is None:
        salt = b"\x00" * SALT_SIZE
    if nonce is None:
        nonce = b"\x00" * NONCE_SIZE
    if len(salt) != SALT_SIZE:
        raise KeystoreFormatError("salt must be %d bytes" % SALT_SIZE)
    if len(nonce) != NONCE_SIZE:
        raise KeystoreFormatError("nonce must be %d bytes" % NONCE_SIZE)
    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    ciphertext = _xor_stream(payload, enc_key, nonce)
    tag = _integrity_tag(mac_key, nonce, ciphertext)
    return {
        "version": VAULT_VERSION,
        "kdf": "pbkdf2-sha256",
        "iterations": iterations,
        "salt": _b64encode(salt),
        "nonce": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
        "tag": _b64encode(tag),
    }


def decrypt_vault(vault, passphrase):
    """Open a vault dictionary and return the 64 byte ed25519 keypair."""
    if not isinstance(vault, dict):
        raise KeystoreFormatError("vault must be a JSON object")
    version = vault.get("version", VAULT_VERSION)
    if version != VAULT_VERSION:
        raise KeystoreFormatError("unsupported vault version: %r" % (version,))
    kdf = vault.get("kdf", "pbkdf2-sha256")
    if kdf != "pbkdf2-sha256":
        raise KeystoreFormatError("unsupported kdf: %r" % (kdf,))
    iterations = vault.get("iterations", DEFAULT_ITERATIONS)
    if not isinstance(iterations, int) or isinstance(iterations, bool):
        raise KeystoreFormatError("kdf iterations must be an integer")
    salt = _b64decode(vault.get("salt"), "salt")
    nonce = _b64decode(vault.get("nonce"), "nonce")
    ciphertext = _b64decode(vault.get("ciphertext"), "ciphertext")
    tag = _b64decode(vault.get("tag"), "tag")
    if len(salt) != SALT_SIZE:
        raise KeystoreFormatError("salt must be %d bytes" % SALT_SIZE)
    if len(nonce) != NONCE_SIZE:
        raise KeystoreFormatError("nonce must be %d bytes" % NONCE_SIZE)
    if len(ciphertext) != KEYPAIR_SIZE:
        raise KeystoreFormatError(
            "ciphertext must be %d bytes, got %d" % (KEYPAIR_SIZE, len(ciphertext))
        )
    if len(tag) != TAG_SIZE:
        raise KeystoreFormatError("tag must be %d bytes" % TAG_SIZE)
    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    expected = _integrity_tag(mac_key, nonce, ciphertext)
    if not hmac.compare_digest(expected, tag):
        raise WrongPasswordError("passphrase rejected by the vault integrity tag")
    return _check_keypair_shape(_xor_stream(ciphertext, enc_key, nonce))


def keypair_to_json(keypair):
    """Return the Solana CLI keypair JSON form (a list of 64 byte values)."""
    payload = _check_keypair_shape(keypair)
    return json.dumps(list(payload))


def parse_keypair_json(text):
    """Parse the Solana CLI keypair JSON form back into raw bytes."""
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise KeystoreFormatError("keypair JSON is malformed") from exc
    if not isinstance(parsed, list) or not all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
        for item in parsed
    ):
        raise KeystoreFormatError("keypair JSON must be a list of byte values")
    return _check_keypair_shape(bytes(parsed))


class VaultDecryptor:
    """Facade that loads a vault file, restores the keypair and renders exports."""

    def __init__(self, vault):
        if isinstance(vault, str):
            try:
                vault = json.loads(vault)
            except ValueError as exc:
                raise KeystoreFormatError("vault file is not valid JSON") from exc
        if not isinstance(vault, dict):
            raise KeystoreFormatError("vault must be a JSON object")
        self.vault = vault

    @classmethod
    def from_file(cls, path):
        with open(path, "r", encoding="utf-8") as handle:
            return cls(handle.read())

    def decrypt(self, passphrase):
        return decrypt_vault(self.vault, passphrase)

    def describe(self, keypair):
        payload = _check_keypair_shape(keypair)
        seed = payload[:SEED_SIZE]
        public = payload[SEED_SIZE:]
        return {
            "seed": seed,
            "public": public,
            "seed_base58": b58encode(seed),
            "public_base58": b58encode(public),
            "keypair_base58": b58encode(payload),
        }

    def export(self, keypair, fmt="base58"):
        info = self.describe(keypair)
        if fmt == "base58":
            return info["keypair_base58"]
        if fmt == "json":
            return keypair_to_json(info["seed"] + info["public"])
        raise VaultError("unsupported export format: %r" % (fmt,))

    def report(self, keypair):
        info = self.describe(keypair)
        return {
            "public_key": info["public_base58"],
            "seed_base58": info["seed_base58"],
            "keypair_base58": info["keypair_base58"],
            "keypair_json": keypair_to_json(info["seed"] + info["public"]),
        }
