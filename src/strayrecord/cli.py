import argparse
import errno
import os
import signal
import sys
import traceback
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn, override

from strayrecord.clean import clean

if TYPE_CHECKING:
    from strayrecord.command import Outside

PROGRAM = "strayrecord"
ACCOUNTS = ("cloudflare", "route53")
CLOSED_PIPE = errno.EINVAL if sys.platform == "win32" else errno.EPIPE
CLEAN, FOUND, WRONG_USAGE, NOT_FINISHED = range(4)
LONGEST_WAIT = 3600
CHECK_CODES = (
    "exit codes: 0 nothing is stray and nothing needs a look, 1 something is stray, "
    "2 wrong usage, 3 nothing is known to be stray, and something was not checked or needs a look"
)
RANGES_CODES = "exit codes: 0 done, 2 wrong usage, 3 a list could not be had"


class StopError(Exception):
    """The run cannot go on, with the reason for the user."""

    def __init__(self, reason: str, code: int = NOT_FINISHED) -> None:
        super().__init__(reason)
        self.code = code


class Parser(argparse.ArgumentParser):
    @override
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(WRONG_USAGE, f"{self.prog}: {clean(message)}\n")


def seconds(text: str) -> float:
    if not text.isascii() or not text.isdigit() or int(text) > LONGEST_WAIT:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a number of seconds up to {LONGEST_WAIT}"
        )
    return float(text)


def arguments() -> argparse.ArgumentParser:
    parser = Parser(
        prog=PROGRAM,
        allow_abbrev=False,
        description="Finds DNS records that point to services you no longer have. It only reads.",
        epilog=f"example: {PROGRAM} check example.com.zone --mine-file servers.txt",
    )
    parser.add_argument("--version", action="version", version=version(PROGRAM))
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    purpose = "Say about every record of a zone whether it is stray, in use or not certain."
    check = commands.add_parser(
        "check", help=purpose, description=purpose, epilog=CHECK_CODES, allow_abbrev=False
    )
    check.add_argument(
        "zones",
        nargs="+",
        metavar="zone",
        help="a zone file, - for the standard input, or with --from the name of a zone",
    )
    check.add_argument(
        "--from",
        dest="account",
        choices=ACCOUNTS,
        help="read the zones from this account, with a key from the environment",
    )
    check.add_argument(
        "--origin",
        metavar="name",
        help="the name of the zone, for a file that does not have it",
    )
    check.add_argument(
        "--mine",
        action="append",
        default=[],
        metavar="entry",
        help="an address, a network, a name or *.name that is yours",
    )
    check.add_argument(
        "--mine-file",
        action="append",
        default=[],
        type=Path,
        metavar="file",
        help="a file with such entries, and # before a remark",
    )
    check.add_argument(
        "--mine-is-complete",
        action="store_true",
        help="the list has every address that is yours or that a supplier gave you, "
        "so any other address is stray",
    )
    check.add_argument(
        "--http",
        action="store_true",
        help="ask known services for the page of a name, once for each name",
    )
    check.add_argument(
        "--accept", type=Path, metavar="file", help="findings that were looked at, in TOML"
    )
    check.add_argument(
        "--resolver",
        action="append",
        metavar="address",
        help="a resolver that knows the names inside your network, instead of the one of "
        "this machine",
    )
    check.add_argument(
        "--wait",
        type=seconds,
        default=10.0,
        metavar="seconds",
        help="the time before what seems stray is looked at again, 10 by default",
    )
    check.add_argument("--all", action="store_true", help="also show what is in use")
    check.add_argument(
        "--quiet", action="store_true", help="only show what is stray or needs a look"
    )
    check.add_argument("--json", action="store_true", help="one JSON document with all records")
    check.add_argument(
        "--output",
        type=Path,
        metavar="file",
        help="write the report to a file that only you can read",
    )
    add_ranges(check, "the lists that 'strayrecord ranges' wrote, instead of those in the cache")
    purpose = "Get the lists of addresses that providers publish, and keep them."
    ranges = commands.add_parser(
        "ranges",
        help=purpose,
        description=purpose,
        epilog=RANGES_CODES,
        allow_abbrev=False,
    )
    add_ranges(ranges, "where to keep them, instead of in the cache")
    return parser


def add_ranges(parser: argparse.ArgumentParser, purpose: str) -> None:
    parser.add_argument("--ranges", type=Path, metavar="file", help=purpose)


def run(given: list[str] | None, outside: Outside | None) -> int:
    options = arguments().parse_args(given)
    from strayrecord import command  # noqa: PLC0415  # it is slow to load, and help does not need it

    chosen = command.run_check if options.command == "check" else command.run_ranges
    try:
        return chosen(options, outside or command.Outside())
    except StopError as error:
        sys.stderr.write(f"{PROGRAM}: {clean(str(error))}\n")
        return error.code


def put(text: str) -> None:
    """Writes the result. Who closes the pipe early has seen enough, and gets the same exit code."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError as error:
        if error.errno != CLOSED_PIPE:
            raise
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def stop(number: int, _: object) -> NoReturn:
    sys.exit(128 + number)


def main(given: list[str] | None = None, outside: Outside | None = None) -> int:
    if sys.stdout is None:
        sys.exit(f"{PROGRAM}: there is no standard output")
    signal.signal(signal.SIGTERM, stop)
    try:
        try:
            return run(given, outside)
        finally:
            sys.stdout.flush()
    except KeyboardInterrupt:
        return 128 + signal.SIGINT
    except OSError as error:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        if error.errno != CLOSED_PIPE:
            sys.stderr.write(f"{PROGRAM}: {error.strerror}\n")
            return NOT_FINISHED
    except Exception:  # noqa: BLE001  # the code of a crash would say that something is stray
        traceback.print_exc()
        sys.stderr.write(f"{PROGRAM}: this is a fault of {PROGRAM}, nothing is known\n")
        return NOT_FINISHED
    return CLEAN
