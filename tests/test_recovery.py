import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from phantomkeypair.recovery import (
    KeystoreFormatError,
    VaultDecryptor,
    WrongPasswordError,
    b58decode,
    b58encode,
    decrypt_vault,
    encrypt_vault,
    keypair_to_json,
    parse_keypair_json,
)
from phantomkeypair.runner import RecoveryRunner


def build_keypair():
    """Build a deterministic 64 byte keypair without touching any real wallet."""
    seed = bytes((index * 7 + 3) % 256 for index in range(32))
    public = bytes((index * 11 + 5) % 256 for index in range(32))
    return seed + public

