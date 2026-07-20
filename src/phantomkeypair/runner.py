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
