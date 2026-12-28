"""Everything that a judgement can look at."""

from collections.abc import Iterable
from dataclasses import dataclass, field

import dns.name
from dns.name import Name

from strayrecord.mine import Mine
from strayrecord.model import Judgement, Verdict, Zone, bare, look_again
from strayrecord.page import Pages
from strayrecord.ranges import Ranges
from strayrecord.resolve import Resolver

TOP = dns.name.from_text("com.")
SECOND_LEVELS = {
    b"ac",
    b"co",
    b"com",
    b"edu",
    b"go",
    b"gov",
    b"ltd",
    b"me",
    b"ne",
    b"net",
    b"or",
    b"org",
    b"plc",
}
INSIDE_ONLY = {
    b"ad",
    b"corp",
    b"home",
    b"int",
    b"intern",
    b"internal",
    b"intranet",
    b"lan",
    b"local",
    b"localdomain",
    b"private",
    b"privatelink",
}


@dataclass
class World:
    """One zone, what its owner has, and the ways to look at the rest."""

    zone: Zone
    mine: Mine
    ranges: Ranges | None
    resolver: Resolver
    pages: Pages | None = None
    obstacle: str | None = None
    zones: tuple[Zone, ...] = ()
    _served: dict[Name, bool] = field(default_factory=dict)

    def is_served(self, zone: Name) -> bool:
        """Whether a zone answers on the internet."""
        if zone not in self._served:
            self._served[zone] = self.resolver.serves(zone)
        return self._served[zone]

    def is_own(self, name: Name) -> bool:
        """Whether the zone itself says what is at this name."""
        return name.is_subdomain(self.zone.name) and not self.zone.is_delegated(name)


def looks_internal(name: Name) -> bool:
    return any(label.lower() in INSIDE_ONLY for label in name.labels)


def is_top(name: Name) -> bool:
    return len(name.labels) == len(TOP.labels)


def is_registry(name: Name) -> bool:
    """Whether domains are registered right below this name, so what is gone there can be bought."""
    if is_top(name):
        return True
    return (
        len(name.labels) == len(TOP.labels) + 1
        and len(name.labels[1]) == len(b"uk")
        and name.labels[0].lower() in SECOND_LEVELS
    )


def of_several(judgements: Iterable[Judgement], what: str) -> Judgement:
    """What holds for something with more than one end. It is stray when no end is left."""
    every = list(judgements)
    if len(every) == 1 or all(one.is_stray for one in every):
        return every[0]
    for one in every:
        if one.verdict is Verdict.IN_USE:
            return one
    lost = [one for one in every if one.is_stray]
    if lost:
        return look_again(
            f"only a part of {what} is stray: {lost[0].why}", lost[0].asked, seems_gone=True
        )
    return next((one for one in every if not one.settled), every[0])


def led_to(name: Name, found: Judgement) -> Judgement:
    """The same judgement, for a record that leads to the one it was made about."""
    return Judgement(
        found.verdict,
        f"{bare(name)}: {found.why}",
        found.settled,
        found.part,
        found.claim,
        found.asked,
        found.seems_gone,
    )
