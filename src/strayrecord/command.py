"""What the commands do, between the arguments and the exit code."""

import argparse
import ipaddress
import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from importlib.metadata import version
from pathlib import Path

import dns.exception
import dns.name
from dns.name import Name

from strayrecord.accept import Accepted, AcceptError, apply, read_accepted
from strayrecord.account import ACCOUNTS
from strayrecord.clean import clean
from strayrecord.cli import CLEAN, FOUND, NOT_FINISHED, PROGRAM, WRONG_USAGE, StopError
from strayrecord.mine import ListError, Mine, entries_in, read_list
from strayrecord.model import Zone
from strayrecord.page import Pages
from strayrecord.ranges import SOURCES, Fetch, Ranges, RangesError, collect, load, save
from strayrecord.report import Report, document, lines
from strayrecord.resolve import own_resolvers
from strayrecord.run import Check
from strayrecord.store import write_private
from strayrecord.web import fetcher
from strayrecord.wire import Route, Wire, now, straight
from strayrecord.zonefile import LARGEST, ZoneError, read_file

AGENT = f"{PROGRAM}/{version(PROGRAM)} (+https://github.com/umpty/{PROGRAM})"
OLD_AFTER = 60


def own_fetch(address: str, headers: Mapping[str, str]) -> bytes:
    return fetcher(AGENT, address, headers)


@dataclass(frozen=True, slots=True)
class Outside:
    """The ways out of this program. Tests lead them to servers of their own."""

    route: Route = straight
    fetch: Fetch = own_fetch
    pause: float = 0.05
    patience: float = 2.0


def resolvers(options: argparse.Namespace) -> list[str]:
    try:
        return [str(ipaddress.ip_address(one)) for one in options.resolver]
    except ValueError as error:
        raise StopError(f"--resolver: {error}", WRONG_USAGE) from None


def zone_name(text: str) -> Name:
    try:
        name = dns.name.from_text(text).canonicalize()
    except (dns.exception.DNSException, UnicodeError) as error:
        raise StopError(f"{text!r} is not a name: {error}", WRONG_USAGE) from None
    if name == dns.name.root:
        raise StopError("the root is not a zone of yours", WRONG_USAGE)
    return name


def cache_file(environment: Mapping[str, str]) -> Path:
    if given := environment.get("XDG_CACHE_HOME"):
        return Path(given) / PROGRAM / "ranges.json"
    if sys.platform == "win32":
        start = Path(environment.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        start = Path.home() / "Library" / "Caches"
    else:
        start = Path.home() / ".cache"
    return start / PROGRAM / "ranges.json"


def reading[T](file: Path, read: Callable[[bytes], T]) -> T:
    """Reads a file that the user names, and says which one when that fails."""
    try:
        if str(file) == "-":
            raw = sys.stdin.buffer.read(LARGEST + 1)
        else:
            with file.open("rb") as stream:
                raw = stream.read(LARGEST + 1)
        return read(raw)
    except OSError as error:
        raise StopError(f"{file}: {error.strerror}") from None
    except UnicodeDecodeError:
        raise StopError(f"{file}: it is not UTF-8") from None
    except (AcceptError, ListError, ZoneError) as error:
        raise StopError(f"{file}: {error}") from None


def read_zones(options: argparse.Namespace, outside: Outside) -> list[Zone]:
    given: list[str] = options.zones
    origin = zone_name(options.origin) if options.origin else None
    if options.account is None:
        zones = [reading(Path(one), partial(read_file, Path(one), origin=origin)) for one in given]
    else:
        if options.origin:
            raise StopError("--origin is for files, and not for --from", WRONG_USAGE)
        zones = [from_account(options.account, one, outside) for one in given]
    names = [zone.name for zone in zones]
    if len(set(names)) < len(names):
        raise StopError("the same zone is given twice", WRONG_USAGE)
    return zones


def from_account(account: str, given: str, outside: Outside) -> Zone:
    name = zone_name(given)
    try:
        return ACCOUNTS[account](name, os.environ, outside.fetch)
    except (ZoneError, OSError) as error:
        raise StopError(f"{given}: {error}") from None
    except ValueError, KeyError, TypeError, SyntaxError:
        raise StopError(f"{given}: {account} sends an answer that cannot be read") from None


def read_mine(options: argparse.Namespace) -> Mine:
    entries = list(options.mine)
    for file in options.mine_file:
        entries += reading(file, lambda raw: checked(entries_in(raw.decode("utf-8-sig"))))
    if options.mine_is_complete and not entries:
        raise StopError("--mine-is-complete needs a list: --mine or --mine-file", WRONG_USAGE)
    try:
        return read_list(entries, is_complete=options.mine_is_complete)
    except ListError as error:
        raise StopError(f"--mine: {error}", WRONG_USAGE) from None


def checked(entries: list[str]) -> list[str]:
    read_list(entries)
    return entries


def read_ranges(options: argparse.Namespace) -> Ranges | None:
    file = options.ranges or cache_file(os.environ)
    try:
        ranges = load(file)
    except RangesError as error:
        raise StopError(str(error)) from None
    except OSError as error:
        raise StopError(f"{file}: {error.strerror}") from None
    if ranges is None and options.ranges:
        raise StopError(f"{file} is not there. '{PROGRAM} ranges --ranges {file}' writes it")
    return ranges


def notes_about(ranges: Ranges | None, zones: list[Zone]) -> list[str]:
    if not any(one.kind in {"A", "AAAA", "TXT"} for zone in zones for one in zone.records):
        return []
    if ranges is None:
        return [f"'{PROGRAM} ranges' was not run, so it is not known which provider has an address"]
    notes = []
    age = (datetime.now(UTC).date() - datetime.fromisoformat(ranges.oldest).date()).days
    if age > OLD_AFTER:
        notes.append(f"the lists of providers are {age} days old. '{PROGRAM} ranges' renews them")
    if ranges.missing:
        notes.append(f"there is no list of: {', '.join(ranges.missing)}")
    return notes


def progress(text: str) -> None:
    if sys.stderr.isatty():
        sys.stderr.write(f"\r\x1b[K{text}")
        sys.stderr.flush()


def run_check(options: argparse.Namespace, outside: Outside) -> int:
    started = now()
    if options.quiet and options.all:
        raise StopError("--quiet and --all exclude each other", WRONG_USAGE)
    files = [*map(str, (*options.mine_file, options.accept)), *options.zones]
    if files.count("-") > 1:
        raise StopError("the standard input can only be read once", WRONG_USAGE)
    own = own_resolvers() if options.resolver is None else resolvers(options)
    accepted: list[Accepted] = []
    if options.accept:
        accepted = reading(options.accept, lambda raw: read_accepted(raw.decode("utf-8")))
    mine = read_mine(options)
    ranges = read_ranges(options)
    zones = read_zones(options, outside)
    check = Check(
        mine,
        ranges,
        lambda: Wire(outside.route, outside.pause, outside.patience),
        own,
        Pages(AGENT, outside.route) if options.http else None,
        options.wait,
        progress,
    )
    try:
        findings = check.run(zones)
    finally:
        progress("")
    findings, unused = apply(accepted, findings, datetime.now(UTC).date())
    gaps = [note for zone in zones for note in zone.notes]
    report = Report(
        version(PROGRAM),
        started,
        now(),
        tuple(zones),
        tuple(findings),
        (*gaps, *check.notes, *notes_about(ranges, zones), *unused),
        ranges.oldest if ranges else None,
        bool(gaps),
    )
    deliver(options, report)
    if report.open_strays:
        return FOUND
    return NOT_FINISHED if report.unsettled or report.has_gaps else CLEAN


def deliver(options: argparse.Namespace, report: Report) -> None:
    if options.json:
        text = json.dumps(document(report), indent=2) + "\n"
    else:
        shown = lines(report, everything=options.all, quiet=options.quiet)
        text = "".join(f"{line}\n" for line in shown)
    if options.output is None:
        sys.stdout.write(text)
        return
    try:
        write_private(options.output, text)
    except OSError as error:
        raise StopError(f"{options.output}: {error.strerror}") from None


def run_ranges(options: argparse.Namespace, outside: Outside) -> int:
    file = options.ranges or cache_file(os.environ)
    try:
        known = load(file)
    except RangesError:
        known = None
    ranges, failures = collect(outside.fetch, known)
    for provider, why in failures.items():
        kept = "the list from before stays" if provider in ranges.dates else "there is no list"
        sys.stderr.write(f"{PROGRAM}: {provider}: {why}, {kept}\n")
    if len(failures) < len(SOURCES):
        save(ranges, file)
        count = sum(len(entries) for held in ranges.networks.values() for entries in held.values())
        sys.stdout.write(
            f"{count} networks of {len(ranges.dates)} providers in {clean(str(file))}\n"
        )
    return NOT_FINISHED if failures else CLEAN
