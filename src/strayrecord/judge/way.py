"""The names between a record and its end, and what is seen at each of them."""

from dataclasses import dataclass, replace
from enum import Enum, auto

import dns.rdatatype
from dns.name import Name
from dns.rdata import Rdata
from dns.rdatatype import RdataType

from strayrecord.model import ALIAS, Record, Zone

A = dns.rdatatype.A
AAAA = dns.rdatatype.AAAA
SOA = dns.rdatatype.SOA
ADDRESSES = {"A": A, "AAAA": AAAA}


class Seen(Enum):
    """What the internet or the zone shows at a name."""

    NOTHING = auto()
    ALIAS = auto()
    HIDDEN_ALIAS = auto()
    THIS = auto()
    ADDRESSES = auto()
    DELEGATION = auto()


@dataclass(frozen=True, slots=True)
class Step:
    """One name, the question that shows whether somebody else sees the same, and the answer."""

    name: Name
    seen: Seen
    kind: RdataType = A
    data: tuple[Rdata, ...] = ()
    leads_to: Name | None = None


@dataclass(frozen=True, slots=True)
class Way:
    """All names from the record on. It always starts with the name of the record itself."""

    record: Record
    steps: tuple[Step, ...]

    def __post_init__(self) -> None:
        if not self.steps or self.steps[0].name != self.record.owner:
            raise ValueError("a way starts with the name of its record")

    def to(self, step: Step) -> Way:
        return replace(self, steps=(*self.steps, step))

    def has_followed(self, name: Name) -> bool:
        """Whether an alias at this name was followed before."""
        return any(
            step.name == name and step.seen in {Seen.ALIAS, Seen.HIDDEN_ALIAS}
            for step in self.steps
        )

    @property
    def names(self) -> tuple[Name, ...]:
        return tuple(dict.fromkeys(step.name for step in self.steps))

    @property
    def page_of(self) -> Name | None:
        """The name that a visitor types, for the kinds that lead visitors."""
        leads = self.record.kind in {"A", "AAAA", "CNAME", ALIAS}
        return self.record.owner if leads else None


def shown_by(zone: Zone, record: Record) -> Step:
    """What a zone shows at the name of one of its records."""
    data = record.data
    if isinstance(data, Name):
        return Step(record.owner, Seen.HIDDEN_ALIAS, leads_to=data.canonicalize())
    if record.kind == "CNAME":
        alias: Name = data.target  # type: ignore[attr-defined]  # the kind has it
        return Step(record.owner, Seen.ALIAS, leads_to=alias.canonicalize())
    if record.kind == "NS":
        return Step(record.owner, Seen.DELEGATION, SOA)
    if record.kind in ADDRESSES:
        every = tuple(
            one.data
            for one in zone.at(record.owner)
            if one.kind == record.kind and isinstance(one.data, Rdata)
        )
        return Step(record.owner, Seen.THIS, data.rdtype, every)
    return Step(record.owner, Seen.THIS, data.rdtype, (data,))


def start(zone: Zone, record: Record) -> Way:
    return Way(record, (shown_by(zone, record),))
