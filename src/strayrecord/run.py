"""Judges all records of the zones, and looks a second time before it calls one stray."""

import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace

from strayrecord.judge import judge
from strayrecord.judge.world import World
from strayrecord.mine import Mine
from strayrecord.model import Finding, Judgement, Record, Verdict, Zone, look_again
from strayrecord.page import Pages
from strayrecord.ranges import Ranges
from strayrecord.resolve import Resolver
from strayrecord.wire import Wire

WORKERS = 16


@dataclass
class Check:
    """What one run needs to know."""

    mine: Mine
    ranges: Ranges | None
    wire: Callable[[], Wire]
    own: Sequence[str] = ()
    pages: Pages | None = None
    wait: float = 10.0
    progress: Callable[[str], None] = lambda _: None
    notes: list[str] = field(default_factory=list)
    stopped: threading.Event = field(default_factory=threading.Event)

    def __post_init__(self) -> None:
        if self.pages:
            self.pages.stopped = self.stopped

    def resolver(self) -> Resolver:
        wire = self.wire()
        wire.stopped = self.stopped
        return Resolver(wire, self.own)

    def worlds(self, zones: Sequence[Zone]) -> dict[int, World]:
        """One world for each zone. All of them share what the resolver saw in this round."""
        self.progress("looking for the root servers")
        resolver = self.resolver()
        obstacle = resolver.obstacle()
        if not obstacle:
            resolver.check_own()
            if resolver.liars:
                self.notes.append(
                    f"{', '.join(sorted(resolver.liars))} says of every name that it exists, "
                    "so nothing is called stray by its name. Name a good one with --resolver"
                )
        return {
            id(zone): World(
                zone, self.mine, self.ranges, resolver, self.pages, obstacle, tuple(zones)
            )
            for zone in zones
        }

    def run(self, zones: Sequence[Zone]) -> list[Finding]:
        work = [(zone, record) for zone in zones for record in zone.records]
        first = self.round(zones, work)
        self.notes = list(dict.fromkeys(self.notes))
        again = [place for place, one in enumerate(first) if one.is_stray and one.asked]
        if again:
            self.progress(f"{len(again)} records are looked at again in {self.wait:g} seconds")
            self.stopped.wait(self.wait)
            if self.pages:
                self.pages.start_again()
            second = self.round(zones, [work[place] for place in again])
            for place, judgement in zip(again, second, strict=True):
                first[place] = agreed(first[place], judgement)
        self.notes = list(dict.fromkeys(self.notes))
        return [
            Finding(zone, record, judgement)
            for (zone, record), judgement in zip(work, first, strict=True)
        ]

    def round(self, zones: Sequence[Zone], work: Sequence[tuple[Zone, Record]]) -> list[Judgement]:
        worlds = self.worlds(zones)
        done: list[Judgement] = []
        pool = ThreadPoolExecutor(WORKERS)
        try:
            for judgement in pool.map(lambda one: judge(worlds[id(one[0])], one[1]), work):
                done.append(judgement)
                self.progress(f"{len(done)} of {len(work)} records")
        except BaseException:
            self.stopped.set()
            raise
        finally:
            pool.shutdown(cancel_futures=True)
        return done


def agreed(first: Judgement, second: Judgement) -> Judgement:
    """Stray is only what was stray both times, for the same reason."""
    asked = first.asked + second.asked
    if not second.is_stray:
        return look_again(
            f"the first time it seemed to be gone ({first.why}), the second time not: {second.why}",
            asked,
            seems_gone=True,
        )
    if (first.part, first.claim) != (second.part, second.claim):
        return look_again(f"two looks saw different things: {first.why}, and {second.why}", asked)
    return replace(second, asked=asked)


def order(finding: Finding) -> tuple[int, int, int]:
    """The most serious first: name servers, then names that others can take."""
    verdicts = list(Verdict)
    judgement = finding.judgement
    urgent = 0 if finding.record.kind == "NS" else 1 if judgement.claim else 2
    return (
        verdicts.index(judgement.verdict),
        judgement.settled,
        urgent if judgement.is_stray else 0,
    )
