"""The one place where a record is called stray, and everything that stands in the way of that."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

import dns.name
from dns.name import Name

from strayrecord.judge.world import World, looks_internal
from strayrecord.model import Asked, Judgement, Verdict, bare, look_again


@dataclass(frozen=True, slots=True)
class Proof:
    """Why something seems to be gone, and all that was needed to see it.

    The names are the ones on the way, from the record to the end. The doubts are what the kind of
    record knows about itself.
    """

    why: str
    asked: tuple[Asked, ...] = ()
    names: tuple[Name, ...] = ()
    claim: str | None = None
    doubts: tuple[str, ...] = field(default=())
    needs_the_list: bool = False


def doubts_about(world: World, proof: Proof) -> Iterator[str]:
    if world.obstacle and not proof.needs_the_list:
        yield world.obstacle
    for name in dict.fromkeys(proof.names):
        if world.mine.covers(name):
            yield f"But {bare(name)} is in your list"
        if name.is_subdomain(world.zone.name) and name != world.zone.name:
            name = name.relativize(world.zone.name).concatenate(dns.name.root)  # noqa: PLW2901  # only what is below the zone
        if looks_internal(name):
            yield "It looks like a name from inside a network"
    if proof.needs_the_list:
        if not world.mine.networks:
            yield "There is no list of your addresses to compare it with"
        elif not world.mine.is_complete:
            yield "It is not known whether your list is complete"
        if world.ranges is None:
            yield "Without the lists of providers it can be a shared address"
        elif world.ranges.missing:
            yield f"It can be a shared address, without the list of {world.ranges.missing[0]}"
    yield from proof.doubts


def judged(world: World, proof: Proof) -> Judgement:
    """Stray when nothing is left to doubt, and otherwise something to look at."""
    doubt = next(doubts_about(world, proof), None)
    if doubt:
        return look_again(f"{proof.why}. {doubt}", proof.asked, claim=proof.claim)
    return Judgement(Verdict.STRAY, proof.why, claim=proof.claim, asked=proof.asked)


def holding(doubts: Mapping[str, object]) -> tuple[str, ...]:
    """The doubts that hold."""
    return tuple(doubt for doubt, holds in doubts.items() if holds)
