"""Reads zone files. A line that cannot be read stops the reading: nothing is passed by."""

import re
from pathlib import Path
from typing import Any, override

import dns.exception
import dns.name
import dns.rdataclass
import dns.rdataset
import dns.tokenizer
import dns.transaction
import dns.zonefile
from dns.name import Name

from strayrecord.model import Record, Zone, zone_of

LARGEST = 256 * 1024 * 1024
MOST_RECORDS = 250_000
NOWHERE = dns.name.from_text("origin-is-not-known.invalid.")


class ZoneError(Exception):
    """The zone cannot be read, with the reason for the user."""


class Collector(dns.transaction.Transaction):
    """Keeps every record as it is written.

    The reader of the library drops names outside the zone and all but one CNAME of a name.
    """

    def __init__(self) -> None:
        super().__init__(dns.transaction.TransactionManager())
        self.records: list[Record] = []

    @override
    def add(self, *args: Any) -> None:
        name, _, data = args
        if len(self.records) >= MOST_RECORDS:
            raise ZoneError(f"it has more than {MOST_RECORDS} records")
        self.records.append(Record.of(name, data))

    def _set_origin(self, origin: Name | None) -> None:
        """An origin only matters to the reader itself."""


class Lines(dns.tokenizer.Tokenizer):
    """Knows where a record starts. The library only knows where it stopped reading."""

    start = 1

    @override
    def get(self, want_leading: bool = False, want_comment: bool = False) -> dns.tokenizer.Token:
        if want_comment:
            self.start = self.line_number
        return super().get(want_leading, want_comment)


class Origins(dns.transaction.TransactionManager):
    @override
    def origin_information(self) -> tuple[Name | None, bool, Name | None]:
        return dns.name.root, False, dns.name.root


def read_text(text: str, origin: Name | None) -> list[Record]:
    collector = Collector()
    collector.manager = Origins()
    tokens = Lines(text, "line")
    reader = dns.zonefile.Reader(tokens, dns.rdataclass.IN, collector, default_ttl=0)
    reader.current_origin = origin or NOWHERE
    reader.last_name = None
    try:
        reader.read()
    except dns.exception.DNSException as error:
        raise ZoneError(f"line {tokens.start}: {explained(error)}") from None
    except ValueError as error:
        raise ZoneError(f"line {tokens.start}: {error}") from None
    return collector.records


def explained(error: dns.exception.DNSException) -> str:
    text = re.sub(r"^line:\d+: ", "", str(error))
    if "$INCLUDE" in text:
        return (
            "it includes another file, which is not followed. "
            "'named-compilezone -o whole.zone <zone> <file>' writes all of it in one file"
        )
    return text or "it cannot be read"


def with_the_dot(records: list[Record], origin: Name) -> list[Record]:
    """Cloudflare writes the zone in front of the start of authority without the last dot."""
    owners = {record.owner for record in records}

    def owner_of(record: Record) -> Name:
        if record.kind != "SOA" or record.owner == origin or not record.owner.is_subdomain(origin):
            return record.owner
        meant = record.owner.relativize(origin).concatenate(dns.name.root)
        is_known = meant == origin or any(one.is_subdomain(meant) for one in owners)
        return meant if is_known else record.owner

    return [Record(owner_of(one), one.kind, one.data) for one in records]


def read_zone(text: str, source: str, origin: Name | None = None) -> Zone:
    """Reads one zone. The start of authority says which zone it is, or else the origin."""
    records = with_the_dot(read_text(text, origin), origin or NOWHERE)
    if not records:
        raise ZoneError("it has no records")
    if any(
        NOWHERE.to_text() in f"{record.owner.to_text()} {record.data.to_text()}"
        for record in records
    ):
        raise ZoneError(
            "it has names without a domain and no $ORIGIN. Name the zone with --origin example.com"
        )
    tops = {record.owner for record in records if record.kind == "SOA"}
    if len(tops) > 1:
        raise ZoneError("it has more than one zone. Give each zone a file of its own")
    top = tops.pop() if tops else origin
    if top is None:
        raise ZoneError("no SOA record says which zone it is. Name it with --origin example.com")
    if origin and origin.canonicalize() != top:
        raise ZoneError(f"it is the zone {top.to_text()}, and --origin names {origin.to_text()}")
    return zone_of(top, source, records)


def decode(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def read_file(path: Path, raw: bytes, origin: Name | None = None) -> Zone:
    if len(raw) > LARGEST:
        raise ZoneError(f"it is larger than {LARGEST // 1024 // 1024} MB")
    try:
        text = decode(raw)
    except UnicodeDecodeError as error:
        line = raw[: error.start].count(b"\n") + 1
        raise ZoneError(f"line {line}: it is not UTF-8") from None
    return read_zone(text, path.name, origin)
