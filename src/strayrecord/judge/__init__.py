"""Says about each record whether it still leads to something of its owner."""

from collections.abc import Callable
from typing import cast

import dns.name
from dns.name import Name
from dns.rdata import Rdata
from dns.rdtypes.txtbase import TXTBase

from strayrecord.judge.address import judge_address
from strayrecord.judge.name import follow
from strayrecord.judge.server import judge_server
from strayrecord.judge.text import judge_text
from strayrecord.judge.world import World
from strayrecord.model import Judgement, Record, cannot_tell, in_use, look_again

NOTHING = dns.name.root


def pointed(world: World, record: Record, target: Name) -> Judgement:
    """The kinds that say with a single dot that there is nothing."""
    if target == NOTHING:
        if record.kind in {"HTTPS", "SVCB"}:
            return cannot_tell("speaks about its own name")
        return in_use("says on purpose that there is nothing")
    return follow(world, target)


def judge(world: World, record: Record) -> Judgement:
    """One verdict for one record."""
    if not record.owner.is_subdomain(world.zone.name):
        return look_again(f"lies outside the zone {world.zone.name.to_text()}")
    if isinstance(record.data, Name):
        return follow(world, record.data, owner=record.owner)
    find = KINDS.get(record.kind)
    if find is None:
        return look_again(f"records of type {record.kind} are not judged")
    return find(world, record, record.data)


KINDS: dict[str, Callable[[World, Record, Rdata], Judgement]] = {
    "SOA": lambda *_: in_use("belongs to the zone itself"),
    "A": judge_address,
    "AAAA": judge_address,
    "CNAME": lambda world, record, data: follow(world, data.target, owner=record.owner),  # type: ignore[attr-defined]  # the kind has it
    "DNAME": lambda world, _, data: follow(world, data.target),  # type: ignore[attr-defined]  # the kind has it
    "PTR": lambda world, _, data: follow(world, data.target),  # type: ignore[attr-defined]  # the kind has it
    "MX": lambda world, record, data: pointed(world, record, data.exchange),  # type: ignore[attr-defined]  # the kind has it
    "SRV": lambda world, record, data: pointed(world, record, data.target),  # type: ignore[attr-defined]  # the kind has it
    "HTTPS": lambda world, record, data: pointed(world, record, data.target),  # type: ignore[attr-defined]  # the kind has it
    "SVCB": lambda world, record, data: pointed(world, record, data.target),  # type: ignore[attr-defined]  # the kind has it
    "NS": lambda world, record, data: judge_server(world, record, data.target),  # type: ignore[attr-defined]  # the kind has it
    "TXT": lambda world, record, data: judge_text(world, record, cast(TXTBase, data)),
    "SPF": lambda world, record, data: judge_text(world, record, cast(TXTBase, data)),
    "CAA": lambda *_: cannot_tell("nobody can see whether certificates still come from there"),
}
