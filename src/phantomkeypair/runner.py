"""Flag-parsing command line runner for the Phantom keypair recovery tool."""

import argparse
import json
import sys

from . import __version__
from .recovery import (
    DEFAULT_ITERATIONS,
    VaultDecryptor,
    VaultError,
    WrongPasswordError,
    encrypt_vault,
)


class RecoveryRunner:
    """Translate parsed flags into vault recovery actions and exit codes."""

    def __init__(self, stdout=None, stderr=None):
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stderr = stderr if stderr is not None else sys.stderr

    def build_parser(self):
        parser = argparse.ArgumentParser(
            prog="phantom-keypair",
            description=(
                "Decrypt a local Phantom-style Solana vault, restore the ed25519 "
                "keypair and export it as base58 or JSON."
            ),
        )
        parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
        parser.add_argument("--vault", help="path to the vault JSON file")
        parser.add_argument("--passphrase", help="vault passphrase (prefer --passphrase-file)")
        parser.add_argument("--passphrase-file", help="read the passphrase from a text file")
        parser.add_argument(
            "--format",
