"""Phantom keypair recovery: decrypt a local Solana keystore vault.

The package exposes a small stdlib-only crypto core (:mod:`phantomkeypair.recovery`)
and a flag-parsing command line runner (:mod:`phantomkeypair.runner`).
"""

from .recovery import (
    BASE58_ALPHABET,
    VaultDecryptor,
    VaultError,
    b58decode,
    b58encode,
    decrypt_vault,
    encrypt_vault,
    keypair_to_json,
    parse_keypair_json,
)

__version__ = "1.0.0"

__all__ = [
    "BASE58_ALPHABET",
    "VaultDecryptor",
    "VaultError",
    "b58decode",
    "b58encode",
    "decrypt_vault",
    "encrypt_vault",
    "keypair_to_json",
    "parse_keypair_json",
    "__version__",
]
