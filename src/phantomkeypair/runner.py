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
            choices=("base58", "json"),
            default="base58",
            help="export format for the recovered keypair",
        )
        parser.add_argument("--out", help="write the exported keypair to this path")
        parser.add_argument("--report", action="store_true", help="emit a JSON summary report")
        parser.add_argument(
            "--iterations",
            type=int,
            default=DEFAULT_ITERATIONS,
            help="PBKDF2 rounds used by the seal command",
        )
        parser.add_argument(
            "--seal",
            metavar="KEYPAIR_JSON",
            help="seal a Solana keypair JSON file into a new vault",
        )
        return parser

    def _read_passphrase(self, args):
        if args.passphrase_file:
            with open(args.passphrase_file, "r", encoding="utf-8") as handle:
                return handle.read().rstrip("\r\n")
        if args.passphrase is not None:
            return args.passphrase
        raise VaultError("a passphrase is required: use --passphrase or --passphrase-file")

    def run(self, argv):
        args = self.build_parser().parse_args(argv)
        try:
            passphrase = self._read_passphrase(args)
            if args.seal:
                return self._seal(args, passphrase)
            if not args.vault:
                raise VaultError("a vault path is required: use --vault")
            return self._recover(args, passphrase)
        except WrongPasswordError as exc:
            self.stderr.write("error: %s\n" % exc)
            return 2
        except (VaultError, OSError) as exc:
            self.stderr.write("error: %s\n" % exc)
            return 1

    def _seal(self, args, passphrase):
        from .recovery import parse_keypair_json

        with open(args.seal, "r", encoding="utf-8") as handle:
            keypair = parse_keypair_json(handle.read())
        vault = encrypt_vault(keypair, passphrase, iterations=args.iterations)
        target = args.out or args.vault
        if not target:
            self.stdout.write(json.dumps(vault, indent=2, sort_keys=True) + "\n")
            return 0
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(vault, handle, indent=2, sort_keys=True)
            handle.write("\n")
        self.stdout.write("sealed vault written to %s\n" % target)
        return 0

    def _recover(self, args, passphrase):
        decryptor = VaultDecryptor.from_file(args.vault)
        keypair = decryptor.decrypt(passphrase)
        if args.report:
            payload = json.dumps(decryptor.report(keypair), indent=2, sort_keys=True) + "\n"
        else:
            payload = decryptor.export(keypair, args.format) + "\n"
        if args.out:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(payload)
            self.stdout.write("recovered keypair written to %s\n" % args.out)
        else:
            self.stdout.write(payload)
        return 0


def main(argv=None):
    runner = RecoveryRunner()
    return runner.run(sys.argv[1:] if argv is None else list(argv))


if __name__ == "__main__":
    sys.exit(main())
