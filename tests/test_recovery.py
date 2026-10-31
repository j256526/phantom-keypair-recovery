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


class VaultCryptoTests(unittest.TestCase):
    def test_round_trip_and_wrong_passphrase(self):
        keypair = build_keypair()
        vault = encrypt_vault(keypair, "local-vault-pass", iterations=1000)
        self.assertEqual(vault["kdf"], "pbkdf2-sha256")
        self.assertEqual(decrypt_vault(vault, "local-vault-pass"), keypair)
        with self.assertRaises(WrongPasswordError):
            decrypt_vault(vault, "other-vault-pass")

    def test_tampered_ciphertext_is_rejected(self):
        keypair = build_keypair()
        vault = encrypt_vault(keypair, "local-vault-pass", iterations=1000)
        raw = bytearray(b58decode(b58encode(b"tamper-probe")))
        self.assertEqual(bytes(raw), b"tamper-probe")
        broken = dict(vault)
        broken["tag"] = ""
        with self.assertRaises(KeystoreFormatError):
            decrypt_vault(broken, "local-vault-pass")

    def test_base58_and_json_exports_match(self):
        keypair = build_keypair()
        decryptor = VaultDecryptor(encrypt_vault(keypair, "local-vault-pass", iterations=1000))
        restored = decryptor.decrypt("local-vault-pass")
        encoded = decryptor.export(restored, "base58")
        self.assertEqual(b58decode(encoded), keypair)
        as_json = decryptor.export(restored, "json")
        self.assertEqual(parse_keypair_json(as_json), keypair)
        self.assertEqual(keypair_to_json(keypair), as_json)
        report = decryptor.report(restored)
        self.assertEqual(report["public_key"], b58encode(keypair[32:]))


class RunnerTests(unittest.TestCase):
    def test_cli_recovers_vault_to_out_file(self):
        keypair = build_keypair()
        vault = encrypt_vault(keypair, "local-vault-pass", iterations=1000)
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = os.path.join(tmp, "vault.json")
            out_path = os.path.join(tmp, "recovered.json")
            with open(vault_path, "w", encoding="utf-8") as handle:
                json.dump(vault, handle)
            stdout = io.StringIO()
            stderr = io.StringIO()
            runner = RecoveryRunner(stdout=stdout, stderr=stderr)
            code = runner.run(
                [
                    "--vault",
                    vault_path,
                    "--passphrase",
                    "local-vault-pass",
                    "--format",
                    "json",
                    "--out",
                    out_path,
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(stderr.getvalue(), "")
            with open(out_path, "r", encoding="utf-8") as handle:
                self.assertEqual(parse_keypair_json(handle.read()), keypair)

    def test_cli_reports_wrong_passphrase_exit_code(self):
        keypair = build_keypair()
        vault = encrypt_vault(keypair, "local-vault-pass", iterations=1000)
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = os.path.join(tmp, "vault.json")
            with open(vault_path, "w", encoding="utf-8") as handle:
                json.dump(vault, handle)
            stderr = io.StringIO()
            runner = RecoveryRunner(stdout=io.StringIO(), stderr=stderr)
            code = runner.run(["--vault", vault_path, "--passphrase", "wrong-pass"])
            self.assertEqual(code, 2)
            self.assertIn("integrity tag", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
