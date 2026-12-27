"""Judges name servers: whether they answer for the zone that is given to them."""

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
from dns.message import Message
from dns.name import Name

from strayrecord.judge.name import look_at, missing
from strayrecord.judge.world import World
from strayrecord.model import Asked, Judgement, Record, bare, in_use, look_again, stray
from strayrecord.resolve import denial, find
from strayrecord.wire import NO_IPV6

SOA = dns.rdatatype.SOA
A = dns.rdatatype.A
MOST_ADDRESSES = 6
QUESTIONS = 2
KNOWS_NOTHING = {dns.rcode.REFUSED, dns.rcode.NOTAUTH}


def addresses_of(world: World, server: Name) -> tuple[tuple[str, ...], Judgement | None]:
    """The addresses in the zone go first: for a server below its own zone there are no others."""
    here = tuple(
        record.data.to_text() for record in world.zone.at(server) if record.kind in {"A", "AAAA"}
    )
    if here:
        return here, None
    if world.is_own(server):
        return (), None if world.zone.find(server) else missing(world, server)
    _, problem = look_at(world, server, A)
    if problem:
        return (), problem
    return world.resolver.addresses(server), None


def is_server_of(message: Message, zone: Name) -> bool:
    return bool(message.flags & dns.flags.AA and find(message, zone, SOA))


def says_no(message: Message, zone: Name) -> bool:
    """A server that works and does not have the zone. A fault of the server is something else.

    Some balancers answer for one name as its server and do not know what a zone is.
    """
    if message.rcode() in KNOWS_NOTHING:
        return True
    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return False
    if not message.flags & dns.flags.AA:
        return True
    above = denial(message, dns.name.root, zone)
    return not message.answer and above is not None and above != zone


def judge_server(world: World, record: Record, target: Name) -> Judgement:
    server = target.canonicalize()
    if world.obstacle:
        return look_again(world.obstacle)
    addresses, problem = addresses_of(world, server)
    if problem:
        return problem
    if not addresses:
        return look_again(f"{bare(server)} exists, without an address to ask")
    return answers_for(world, record.owner, server, addresses)


def answers_for(world: World, zone: Name, server: Name, addresses: tuple[str, ...]) -> Judgement:
    asked: list[Asked] = []
    good = bad = 0
    for address in addresses[:MOST_ADDRESSES]:
        replies = [world.resolver.wire.ask(address, zone, SOA, server)]
        if replies[0].asked.answer == NO_IPV6:
            continue
        if replies[0].message and is_server_of(replies[0].message, zone):
            good += 1
        else:
            replies.append(world.resolver.wire.ask(address, zone, A, server))
            bad += all(one.message and says_no(one.message, zone) for one in replies)
        asked += [one.asked for one in replies]
    proof = tuple(asked)
    answers = " and ".join(sorted({one.answer for one in asked})) or NO_IPV6
    if good and good == len(asked):
        return in_use(f"answers for {bare(zone)}", proof)
    if not bad or good or bad * QUESTIONS < len(asked):
        return look_again(f"asked for {bare(zone)}, {bare(server)} says: {answers}", proof)
    why = f"{bare(server)} does not know the zone {bare(zone)}, it says: {answers}"
    if is_your_own(world, server, addresses):
        return look_again(f"{why}. It is your own server and may only answer inside", proof)
    if world.is_served(zone):
        return stray(f"{why}. Other name servers do", proof)
    if world.resolver.own_finds_zone(zone):
        return look_again(f"{why}. The resolver of this machine does find the zone", proof)
    return stray(f"{why}. No name server of the zone does", proof)


def is_your_own(world: World, server: Name, addresses: tuple[str, ...]) -> bool:
    return (
        server.is_subdomain(world.zone.name)
        or world.mine.has_name(server)
        or any(world.mine.has_address(address) for address in addresses)
    )
