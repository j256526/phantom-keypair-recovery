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
