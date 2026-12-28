"""Judges name servers: whether they answer for the zone that is given to them."""

from functools import partial

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
from dns.message import Message
from dns.name import Name

from strayrecord.judge.name import look_at, missing
from strayrecord.judge.proof import NoSuchZone, Proof, judged
from strayrecord.judge.way import Seen, Step, Way
from strayrecord.judge.world import World
from strayrecord.model import Asked, Judgement, bare, in_use, look_again
from strayrecord.resolve import Hearing, Said, State, denial, find, hear, target
from strayrecord.wire import NO_IPV6

SOA = dns.rdatatype.SOA
A = dns.rdatatype.A
MOST_NAMES = 10
KNOWS_NOTHING = {dns.rcode.REFUSED, dns.rcode.NOTAUTH}


def addresses_of(world: World, way: Way, server: Name) -> tuple[tuple[str, ...], Judgement | None]:
    """The addresses in the zone go first: for a server below its own zone there are no others."""
    here = tuple(
        record.data.to_text() for record in world.zone.at(server) if record.kind in {"A", "AAAA"}
    )
    if here:
        return here, None
    if world.is_own(server):
        return (), None if world.zone.find(server) else missing(world, way, server)
    _, problem = look_at(world, way, server, A)
    if problem:
        return (), problem
    return world.resolver.addresses(server), None


def meaning(message: Message | None, name: Name) -> Said:
    """Whether a server has a name. A fault of the server says nothing."""
    if message is None:
        return Said.UNCLEAR
    if message.rcode() in KNOWS_NOTHING:
        return Said.NO
    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return Said.UNCLEAR
    if not message.flags & dns.flags.AA:
        return Said.UNCLEAR if message.answer else Said.NO
    if message.answer:
        return Said.YES
    above = denial(message, dns.name.root, name)
    return Said.NO if above is not None and above != name else Said.UNCLEAR


def asks_for(world: World, server: Name, zone: Name, asked: list[Asked], address: str) -> Said:
    """Asks for the start of the zone, and where that is not there for the name itself."""
    reply = world.resolver.wire.ask(address, zone, SOA, server)
    if reply.asked.answer == NO_IPV6:
        return Said.NO_IPV6
    asked.append(reply.asked)
    said = meaning(reply.message, zone)
    if said is Said.YES and reply.message and find(reply.message, zone, SOA):
        return Said.YES
    other = world.resolver.wire.ask(address, zone, A, server)
    asked.append(other.asked)
    return Said.NO if said is meaning(other.message, zone) is Said.NO else Said.UNCLEAR


def judge_server(world: World, way: Way, name: Name) -> Judgement:
    server, zone = name.canonicalize(), way.record.owner
    if world.obstacle:
        return look_again(world.obstacle)
    addresses, problem = addresses_of(world, way, server)
    if problem:
        return problem
    if not addresses:
        return look_again(f"{bare(server)} exists, without an address to ask")
    asked: list[Asked] = []
    heard = hear(server, addresses, partial(asks_for, world, server, zone, asked))
    if heard.all_say(Said.YES):
        return in_use(f"answers for {bare(zone)}", tuple(asked))
    if heard.all_say(Said.NO):
        return without_the_zone(world, way, heard, asked)
    answers = " and ".join(sorted({one.answer for one in asked})) or NO_IPV6
    return look_again(f"asked for {bare(zone)}, {bare(server)} says: {answers}", tuple(asked))


def without_the_zone(world: World, way: Way, heard: Hearing, asked: list[Asked]) -> Judgement:
    """Some balancers know a few names and refuse the zone.

    A name that such a server has proves that it is in use. One that it refuses proves nothing.
    """
    zone, server = way.record.owner, heard.server
    answers = " and ".join(sorted({one.answer for one in asked}))
    below = [name for one in world.zones or (world.zone,) for name in one.used_below(zone)]
    for name in list(dict.fromkeys((*world.mine.listed_below(zone), *below)))[:MOST_NAMES]:
        for address in heard.addresses:
            reply = world.resolver.wire.ask(address, name, A, server)
            asked.append(reply.asked)
            if meaning(reply.message, name) is Said.YES:
                return in_use(
                    f"refuses {bare(zone)} itself, and answers for {bare(name)}", tuple(asked)
                )
    tail = "Other name servers do" if world.is_served(zone) else "No name server of the zone does"
    proof = Proof(
        why=f"{bare(server)} does not know the zone {bare(zone)}, it says: {answers}. {tail}",
        way=way.to(Step(server, Seen.ADDRESSES)),
        evidence=NoSuchZone(heard, others_of(world, way, server)),
        asked=tuple(asked),
        claim=None,
        doubts=(),
    )
    return judged(world, proof)


def others_of(world: World, way: Way, server: Name) -> tuple[Hearing, ...]:
    """What the other name servers of the same zone say. One that is gone has nothing to say."""
    zone = way.record.owner
    names = {
        target(record.data)
        for record in world.zone.at(zone)
        if record.kind == "NS" and not isinstance(record.data, Name)
    }
    others = []
    for other in sorted(names - {server}):
        addresses, _ = addresses_of(world, way, other)
        if addresses:
            others.append(hear(other, addresses, partial(asks_for, world, other, zone, [])))
        else:
            is_gone = not world.is_own(other) and (
                world.resolver.look(other, A).state is State.GONE
            )
            others.append(Hearing(other, (), {}, is_gone))
    return tuple(others)
