"""What is read from a zone, and what is said about it."""

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

import dns.name
import dns.rdata
import dns.rdatatype
from dns.name import Name
from dns.rdata import Rdata
from dns.rdtypes.txtbase import TXTBase

from strayrecord.show import sender_names, shown, text_of

ALIAS = "ALIAS"
MADE_BY_SIGNING = {"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY", "TYPE65534"}


class Verdict(StrEnum):
    """The three things that can be said about a record."""

    STRAY = "stray"
    IN_USE = "in use"
    NOT_CERTAIN = "not certain"


@dataclass(frozen=True, slots=True)
class Record:
    """One record. An alias of a provider has a name as its data."""

    owner: Name
    kind: str
    data: Rdata | Name

    @classmethod
    def of(cls, owner: Name, data: Rdata) -> Record:
        return cls(owner.canonicalize(), dns.rdatatype.to_text(data.rdtype), data)

    @property
    def id(self) -> str:
        """The same on every run, and different when anything in the record changes."""
        text = f"{self.owner.to_text()} {self.kind} {self.data.to_text()}"
        return hashlib.sha256(text.encode()).hexdigest()[:12]

    @property
    def to(self) -> str:
        """What the record points to, without anything that is nobody's business."""
        if isinstance(self.data, Name):
            return bare(self.data)
        return shown(self.data, self.id)


@dataclass(frozen=True, slots=True)
class Asked:
    """One question that was asked and what came back."""

    time: str
    server: str
    question: str
    answer: str


@dataclass(frozen=True, slots=True)
class Judgement:
    """A verdict with its evidence. It is settled when nobody has to look at it again."""

    verdict: Verdict
    why: str
    settled: bool = True
    part: str | None = None
    claim: str | None = None
    asked: tuple[Asked, ...] = ()
    seems_gone: bool = False

    @property
    def is_stray(self) -> bool:
        return self.verdict is Verdict.STRAY


def in_use(why: str, asked: tuple[Asked, ...] = ()) -> Judgement:
    return Judgement(Verdict.IN_USE, why, asked=asked)


def cannot_tell(why: str, asked: tuple[Asked, ...] = ()) -> Judgement:
    """Nobody can see this from outside."""
    return Judgement(Verdict.NOT_CERTAIN, why, asked=asked)


def look_again(
    why: str,
    asked: tuple[Asked, ...] = (),
    part: str | None = None,
    claim: str | None = None,
    *,
    seems_gone: bool = False,
) -> Judgement:
    """It was not checked, or what was seen can mean two things."""
    return Judgement(
        Verdict.NOT_CERTAIN,
        why,
        settled=False,
        part=part,
        asked=asked,
        claim=claim,
        seems_gone=seems_gone,
    )


@dataclass(frozen=True, slots=True)
class Zone:
    """The records of one zone, as somebody who owns it wrote them down."""

    name: Name
    source: str
    records: tuple[Record, ...]
    left_out: int = 0
    notes: tuple[str, ...] = ()
    _by_name: dict[Name, list[Record]] = field(default_factory=dict, repr=False)
    _between: set[Name] = field(default_factory=set, repr=False)

    def __post_init__(self) -> None:
        for record in self.records:
            self._by_name.setdefault(record.owner, []).append(record)
            above = record.owner
            while above != self.name and above.is_subdomain(self.name):
                self._between.add(above)
                above = above.parent()
        self._between.add(self.name)

    def at(self, name: Name) -> list[Record]:
        return self._by_name.get(name, [])

    def is_delegated(self, name: Name) -> bool:
        """Whether other name servers answer for this name."""
        while name != self.name and name.is_subdomain(self.name):
            if any(record.kind == "NS" for record in self.at(name)):
                return True
            name = name.parent()
        return False

    def used_below(self, top: Name) -> list[Name]:
        """The names at or below this one that records of the zone lead to."""
        found = [
            name.canonicalize()
            for record in self.records
            if record.kind != "NS"
            for name in names_in(record.data)
            if name.is_subdomain(top)
        ]
        return list(dict.fromkeys(found))

    def find(self, name: Name) -> list[Record] | None:
        """The records that the zone gives for a name in it, or nothing when it has none."""
        name = name.canonicalize()
        if name in self._between:
            return self.at(name)
        above = name.parent()
        while above not in self._between:
            above = above.parent()
        wild = dns.name.Name((b"*", *above.labels))
        return self.at(wild) or None


@dataclass(frozen=True, slots=True)
class Finding:
    """A record with what is said about it, and whether somebody accepted that."""

    zone: Zone
    record: Record
    judgement: Judgement
    accepted: str | None = None

    @property
    def name(self) -> str:
        """The owner as people write it in the zone."""
        if self.record.owner == self.zone.name:
            return "@"
        if self.record.owner.is_subdomain(self.zone.name):
            return self.record.owner.relativize(self.zone.name).to_text()
        return self.record.owner.to_text()


def names_in(data: Rdata | Name) -> list[Name]:
    """The names that a record leads to, also those of senders of mail in a text."""
    if isinstance(data, Name):
        return [data]
    if isinstance(data, TXTBase):
        return sender_names(text_of(data))
    return [
        name
        for name in (getattr(data, "target", None), getattr(data, "exchange", None))
        if isinstance(name, Name)
    ]


def bare(name: Name) -> str:
    return name.to_text(omit_final_dot=name != dns.name.root)


def zone_of(name: Name, source: str, records: Iterable[Record], notes: Iterable[str] = ()) -> Zone:
    """A zone without what the signing of it made, and with each record once."""
    every = list(dict.fromkeys(records))
    kept = tuple(one for one in every if one.kind not in MADE_BY_SIGNING)
    return Zone(name.canonicalize(), source, kept, len(every) - len(kept), tuple(notes))
