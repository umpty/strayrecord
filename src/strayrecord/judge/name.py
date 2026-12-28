"""Judges names: whether there is still something where they lead."""

import re
from dataclasses import replace
from itertools import pairwise

import dns.name
import dns.rdatatype
from dns.name import Name
from dns.rdata import Rdata
from dns.rdatatype import RdataType

from strayrecord.judge.address import judge_address
from strayrecord.judge.page import judge_page
from strayrecord.judge.proof import NoSuchName, Proof, holding, judged
from strayrecord.judge.way import Seen, Step, Way, shown_by
from strayrecord.judge.world import World, is_registry, is_top, led_to, of_several
from strayrecord.model import (
    Judgement,
    Record,
    bare,
    cannot_tell,
    in_use,
    look_again,
)
from strayrecord.resolve import Sight, State, beside, is_private
from strayrecord.services import Service, service_of

A = dns.rdatatype.A
TXT = dns.rdatatype.TXT
CHALLENGE = b"_acme-challenge"
WORKING = {
    b"_dmarc",
    b"_domainkey",
    b"_mta-sts",
    b"_report",
    b"_smtp",
    b"_spf",
    b"_tcp",
    b"_tls",
    b"_udp",
}
TOKEN = re.compile(rb"_?[0-9a-f]{32}|gv-", re.IGNORECASE)
MOST_STEPS = 10


def follow(world: World, way: Way, name: Name) -> Judgement:
    """Where a name leads, inside the zone by what the zone says and outside by asking."""
    name = name.canonicalize()
    if way.has_followed(name) or len(way.steps) > MOST_STEPS:
        return look_again(f"{bare(name)} is an alias that leads around in a circle")
    if world.is_own(name):
        return inside(world, way, name)
    return outside(world, way, name)


def inside(world: World, way: Way, name: Name) -> Judgement:
    records = world.zone.find(name)
    if records is None:
        return missing(world, way, name)
    ends = [end for record in records if (end := end_of(world, way, name, record)) is not None]
    if not ends:
        return cannot_tell(f"{bare(name)} is in the zone, without an address")
    return led_to(name, of_several(ends, bare(name)))


def end_of(world: World, way: Way, name: Name, record: Record) -> Judgement | None:
    """Where one record at a name leads. The name can be another one than that of a wildcard."""
    further = way.to(replace(shown_by(world.zone, record), name=name))
    leads_to = further.steps[-1].leads_to
    if leads_to is not None:
        return follow(world, further, leads_to)
    if record.kind in {"A", "AAAA"} and isinstance(record.data, Rdata):
        return judge_address(world, further, record.data)
    return None


def missing(world: World, way: Way, name: Name) -> Judgement:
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
        why = f"not in the zone, and {sight.why}"
        if world.mine.has_name(name) and not world.mine.has_name(beside(world.zone.name)):
            return cannot_tell(f"in your list, {why}", sight.asked)
        proof = Proof(
            why=f"{why}{hint}",
            way=along(way, sight),
            evidence=NoSuchName(sight.hearings),
            asked=sight.asked,
            claim=None,
            doubts=(),
        )
        return judged(world, proof)
    if sight.state is State.UNKNOWN:
        return look_again(f"{bare(name)} is not in the zone. {sight.why}", sight.asked)
    return look_again(
        f"{bare(name)} is not in what was read, but the name servers have it. Is that up to date?",
        sight.asked,
    )


def along(way: Way, sight: Sight) -> Way:
    """The way with every name that was seen on the internet."""
    names = (*sight.aliases, sight.name)
    for one, following in pairwise(names):
        way = way.to(Step(one, Seen.ALIAS, leads_to=following))
    if sight.state is State.GONE:
        return way.to(Step(sight.name, Seen.NOTHING))
    if sight.data and sight.data[0].rdtype == TXT:
        return way.to(Step(sight.name, Seen.THIS, TXT, sight.data))
    return way.to(Step(sight.name, Seen.ADDRESSES))


def outside(world: World, way: Way, name: Name) -> Judgement:
    if world.obstacle:
        return look_again(world.obstacle)
    sight = world.resolver.look(name, A)
    if sight.state is State.GONE:
        return gone(world, way, name, sight)
    if sight.state is State.UNKNOWN:
        if world.mine.has_name(name) and is_private(name):
            return cannot_tell(f"in your list, and {sight.why}", sight.asked)
        return look_again(sight.why, sight.asked)
    return there(world, way, name, sight)


def there(world: World, way: Way, name: Name, sight: Sight) -> Judgement:
    """A name that exists. Whose it is, only the list of the user or the service itself can say."""
    if world.mine.has_name(name):
        return in_use(f"{bare(name)} exists and is in your list", sight.asked)
    service = service_of((name, *sight.aliases, sight.name))
    if service and service.page and way.page_of:
        addresses = tuple(one.to_text() for one in sight.data)
        return judge_page(world, along(way, sight), service, addresses)
    if sight.state is State.EMPTY:
        return cannot_tell(f"{bare(name)} exists, without an address", sight.asked)
    if not is_top(name.parent()) and world.resolver.exists_for_every_name(name):
        return cannot_tell(f"{bare(name)} exists, as every name beside it does", sight.asked)
    return cannot_tell(
        f"{bare(name)} exists. Whether it is still yours cannot be seen from outside", sight.asked
    )


def gone(world: World, way: Way, name: Name, sight: Sight) -> Judgement:
    """A name that does not exist. That is proof, except where such names come and go."""
    why = sight.why
    if sight.aliases:
        why = f"{bare(name)} leads to {bare(sight.name)}. {why}"
    service = service_of((sight.name,))
    can_be_bought = is_registry(sight.zone)
    if world.mine.has_name(name) and not (sight.aliases or service or can_be_bought):
        return cannot_tell(f"in your list, and not on the internet: {why}", sight.asked)
    if can_be_bought:
        why = f"{why}. It was never registered, or it expired or is on hold"
    proof = Proof(
        why=why,
        way=along(way, sight),
        evidence=NoSuchName(sight.hearings),
        asked=sight.asked,
        claim=service.claim if service else None,
        doubts=() if is_top(sight.zone) else come_and_go(way, sight, service),
    )
    return judged(world, proof)


def come_and_go(way: Way, sight: Sight, service: Service | None) -> tuple[str, ...]:
    """Why something may still use a name that does not exist now, in a domain that does."""
    owner = way.record.owner
    first = owner.labels[0].lower() if way.page_of else b""
    works = {label.lower() for label in owner.labels} & WORKING
    return holding(
        {
            "Such names are used inside networks": sight.zone == dns.name.root,
            "Such a name may only exist while a certificate is renewed": first == CHALLENGE,
            "It looks like a proof of ownership, which may lead to a name that never existed": (
                (first.startswith(b"_") and not works) or TOKEN.match(sight.name.labels[0])
            ),
            f"That is not proof: {service.off if service else ''}": service and service.off,
        }
    )


def look_at(
    world: World, way: Way, name: Name, kind: RdataType
) -> tuple[Sight | None, Judgement | None]:
    """A name in a text: what is there, or the judgement when there is nothing to see."""
    if world.obstacle:
        return None, look_again(world.obstacle)
    sight = world.resolver.look(name, kind)
    if sight.state is State.GONE:
        return None, gone(world, way, name, sight)
    if sight.state is State.UNKNOWN:
        return None, look_again(sight.why, sight.asked)
    return sight, None
