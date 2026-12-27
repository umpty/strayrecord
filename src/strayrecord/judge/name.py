"""Judges names: whether there is still something where they lead."""

import dns.name
import dns.rdatatype
from dns.name import Name
from dns.rdatatype import RdataType

from strayrecord.judge.address import judge_address
from strayrecord.judge.world import World, is_top, led_to, looks_internal, of_several
from strayrecord.model import (
    Judgement,
    Record,
    bare,
    cannot_tell,
    in_use,
    look_again,
    stray,
)
from strayrecord.page import judge_page
from strayrecord.resolve import Sight, State
from strayrecord.services import Service, service_of

A = dns.rdatatype.A
CHALLENGE = b"_acme-challenge"
MOST_STEPS = 10


def follow(
    world: World, name: Name, owner: Name | None = None, seen: tuple[Name, ...] = ()
) -> Judgement:
    """Where a name leads, inside the zone by what the zone says and outside by asking."""
    name = name.canonicalize()
    if name in seen or len(seen) > MOST_STEPS:
        return look_again(f"{bare(name)} is an alias that leads around in a circle")
    if world.is_own(name):
        return inside(world, name, owner, (*seen, name))
    return outside(world, name, owner)


def inside(world: World, name: Name, owner: Name | None, seen: tuple[Name, ...]) -> Judgement:
    records = world.zone.find(name)
    if records is None:
        return missing(world, name)
    ends = [end for record in records if (end := end_of(world, record, owner, seen)) is not None]
    if not ends:
        return cannot_tell(f"{bare(name)} is in the zone, without an address")
    return led_to(name, of_several(ends, bare(name)))


def end_of(
    world: World, record: Record, owner: Name | None, seen: tuple[Name, ...]
) -> Judgement | None:
    if isinstance(record.data, Name):
        return follow(world, record.data, owner, seen)
    if record.kind == "CNAME":
        return follow(world, record.data.target, owner, seen)  # type: ignore[attr-defined]  # the kind has it
    if record.kind in {"A", "AAAA"}:
        asked = Record(owner, record.kind, record.data) if owner else record
        return judge_address(world, asked, record.data)
    return None


def missing(world: World, name: Name) -> Judgement:
    """A name that should be in the zone and is not."""
    if world.obstacle:
        return look_again(f"{bare(name)} is not in the zone. {world.obstacle}")
    if not world.is_served(world.zone.name):
        return look_again(
            f"{bare(name)} is not in the zone, and the zone does not answer on the internet"
        )
    sight = world.resolver.look(name, A)
    if sight.state is State.GONE:
        ending = bare(name).removesuffix(f".{bare(world.zone.name)}")
        hint = f". Is there a dot missing after {ending}?" if ending.count(".") else ""
        return stray(f"not in the zone, and {sight.why}{hint}", sight.asked)
    if sight.state is State.UNKNOWN:
        return look_again(f"{bare(name)} is not in the zone. {sight.why}", sight.asked)
    return look_again(
        f"{bare(name)} is not in what was read, but the name servers have it. Is that up to date?",
        sight.asked,
    )


def outside(world: World, name: Name, owner: Name | None) -> Judgement:
    if world.obstacle:
        return look_again(world.obstacle)
    sight = world.resolver.look(name, A)
    if sight.state is State.GONE:
        return gone(world, name, sight, owner)
    if sight.state is State.UNKNOWN:
        return look_again(sight.why, sight.asked)
    return there(world, name, sight, owner)


def there(world: World, name: Name, sight: Sight, owner: Name | None) -> Judgement:
    """A name that exists. Whose it is, only the list of the user or the service itself can say."""
    if world.mine.has_name(name):
        return in_use(f"{bare(name)} exists and is in your list", sight.asked)
    service = service_of((name, *sight.aliases, sight.name))
    if service and service.page and owner:
        return judge_page(world.pages, owner, service, tuple(one.to_text() for one in sight.data))
    if sight.state is State.EMPTY:
        return cannot_tell(f"{bare(name)} exists, without an address", sight.asked)
    if not is_top(name.parent()) and world.resolver.exists_for_every_name(name):
        return cannot_tell(f"{bare(name)} exists, as every name beside it does", sight.asked)
    return cannot_tell(
        f"{bare(name)} exists. Whether it is still yours cannot be seen from outside", sight.asked
    )


def gone(world: World, name: Name, sight: Sight, owner: Name | None = None) -> Judgement:
    """A name that does not exist. That is proof, except where such names come and go."""
    why = sight.why
    if sight.aliases:
        why = f"{bare(name)} leads to {bare(sight.name)}. {why}"
    if world.mine.has_name(name) and not sight.aliases:
        return cannot_tell(f"in your list, and not on the internet: {why}", sight.asked)
    if is_top(sight.zone):
        return stray(f"{why}. It was never registered, or it expired or is on hold", sight.asked)
    service = service_of((sight.name,))
    claim = service.claim if service else None
    if doubt := doubt_about(world, name, sight, service, owner):
        return look_again(f"{why}. {doubt}", sight.asked, claim=claim)
    return stray(why, sight.asked, claim=claim)


def doubt_about(
    world: World, name: Name, sight: Sight, service: Service | None, owner: Name | None
) -> str | None:
    """Why something may still use a name that does not exist now."""
    doubts = {
        "But it is in your list": world.mine.has_name(name),
        "Such names are used inside networks": sight.zone == dns.name.root,
        "It looks like a name from inside a network": looks_internal(sight.name),
        "Such a name may only exist while a certificate is renewed": owner is not None
        and owner.labels[0].lower().startswith(CHALLENGE),
        f"That is not proof: {service.off if service else ''}": service and service.off,
    }
    return next((doubt for doubt, holds in doubts.items() if holds), None)


def look_at(world: World, name: Name, kind: RdataType) -> tuple[Sight | None, Judgement | None]:
    """A name in a text: what is there, or the judgement when there is nothing to see."""
    if world.obstacle:
        return None, look_again(world.obstacle)
    sight = world.resolver.look(name, kind)
    if sight.state is State.GONE:
        return None, gone(world, name, sight)
    if sight.state is State.UNKNOWN:
        return None, look_again(sight.why, sight.asked)
    return sight, None
