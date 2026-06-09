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
