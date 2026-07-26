# Phantom Keypair Recovery — Solana Keystore & Vault Decryptor

A keystore plane utility for Solana: it opens a local Phantom-style vault file, restores the 64 byte ed25519 keypair and exports it as base58 or as the Solana CLI keypair JSON array. It is deliberately separate from any mnemonic word-level recovery toolkit, and it runs fully offline with the Python standard library.

## Download

[Windows](../../releases/latest/download/phantom-keypair-win-x64.zip) · [macOS](../../releases/latest/download/phantom-keypair-macos-universal.zip) · [Linux](../../releases/latest/download/phantom-keypair-linux-x86_64.tar.gz)

Compatibility: Windows, macOS and Linux.

## Usage

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="screenshots/phantom-keypair-windows-77690f.jpg" width="240" alt="Phantom Keypair Recovery — Solana Keystore & Vault Decryptor Windows"> | <img src="screenshots/phantom-keypair-linux-c744df.webp" width="280" alt="Phantom Keypair Recovery — Solana Keystore & Vault Decryptor Linux"> | <img src="screenshots/phantom-keypair-macos-c53e48.png" width="250" alt="Phantom Keypair Recovery — Solana Keystore & Vault Decryptor macOS"> |

The runner parses flags, derives the PBKDF2-HMAC-SHA256 keys from the passphrase and verifies the HMAC-SHA256 integrity tag before any key material is released. Typical invocations:

- `phantom-keypair --vault vault.json --passphrase-file phrase.txt --format base58`
- `phantom-keypair --vault vault.json --passphrase-file phrase.txt --report`
- `phantom-keypair --seal keypair.json --passphrase-file phrase.txt --out vault.json`

## Output

![Phantom Keypair Recovery — Solana Keystore & Vault Decryptor verification output](screenshots/phantom-keypair-view1-fa652c.png)

Base58 mode prints the 64 byte keypair as one base58 string. JSON mode prints the Solana CLI array of 64 integers. `--report` returns a JSON object with `public_key`, `seed_base58`, `keypair_base58` and `keypair_json`, and `--out` writes the same payload to a file instead of stdout.

<details>
<summary>Secondary capture</summary>

The report view above shows the recovered public key, seed and keypair fields side by side for a single sealed vault.

</details>

## Local Build

```
phantom-keypair-recovery/
  pyproject.toml
  setup.cfg
  src/phantomkeypair/__init__.py
  src/phantomkeypair/recovery.py
  src/phantomkeypair/runner.py
  tests/test_recovery.py
```

Run the suite with `python3 -m unittest discover -s tests -v` and byte-compile the tree with `python3 -m compileall -q .`. No third-party packages are needed; the crypto core uses only `hashlib`, `hmac`, `base64`, `json` and `struct`.

## Limitations

- The vault format is the documented PBKDF2 + SHA-256 counter mode + HMAC layout of this tool; foreign keystore schemas are rejected with a format error.
- Passphrase guessing is not a feature: the tool decrypts one vault per invocation with the passphrase you supply, and a wrong passphrase exits with status 2.
- No network calls, no RPC lookups and no balance queries are performed, so nothing about the recovered account leaves the machine.

## License

Released under the MIT License. See [LICENSE](LICENSE).
