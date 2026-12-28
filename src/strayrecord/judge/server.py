"""Judges name servers: whether they answer for the zone that is given to them."""

import re
from dataclasses import dataclass, field
from enum import Enum, auto

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
from dns.message import Message
from dns.name import Name

from strayrecord.judge.name import look_at, missing
from strayrecord.judge.proof import Proof, holding, judged
from strayrecord.judge.world import World
from strayrecord.model import Asked, Judgement, Record, bare, in_use, look_again
from strayrecord.resolve import State, denial, find, target
from strayrecord.wire import NO_IPV6

SOA = dns.rdatatype.SOA
A = dns.rdatatype.A
MOST_ADDRESSES = 6
MOST_NAMES = 5
KNOWS_NOTHING = {dns.rcode.REFUSED, dns.rcode.NOTAUTH}
WHOLE_ZONES = re.compile(
    r"ns-\d+\.awsdns-\d+\.(?:com|net|org|co\.uk)"
    r"|ns\d+-\d+\.azure-dns\.(?:com|net|org|info)"
    r"|ns-cloud-[a-z]\d+\.googledomains\.com"
    r"|[a-z]+\.ns\.cloudflare\.com"
    r"|ns[1-3]\.digitalocean\.com"
)


class Says(Enum):
    """What a server says about a name."""

    YES = auto()
    NO = auto()
    UNCLEAR = auto()


@dataclass
class Hearing:
    """The answers of one server on all of its addresses."""

    asked: list[Asked] = field(default_factory=list)
    said: list[Says] = field(default_factory=list)

    def all_say(self, wanted: Says) -> bool:
        return bool(self.said) and all(one is wanted for one in self.said)

    @property
    def answers(self) -> str:
        return " and ".join(sorted({one.answer for one in self.asked})) or NO_IPV6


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


def meaning(message: Message | None, name: Name) -> Says:
    """Whether a server has a name. A fault of the server says nothing."""
    if message is None:
        return Says.UNCLEAR
    if message.rcode() in KNOWS_NOTHING:
        return Says.NO
    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return Says.UNCLEAR
    if not message.flags & dns.flags.AA:
        return Says.UNCLEAR if message.answer else Says.NO
    if message.answer:
        return Says.YES
    above = denial(message, dns.name.root, name)
    return Says.NO if above is not None and above != name else Says.UNCLEAR


def hear(world: World, server: Name, addresses: tuple[str, ...], zone: Name) -> Hearing:
    """Asks for the start of the zone, and where that is not there for the name itself."""
    heard = Hearing()
    for address in addresses[:MOST_ADDRESSES]:
        reply = world.resolver.wire.ask(address, zone, SOA, server)
        heard.asked.append(reply.asked)
        said = meaning(reply.message, zone)
        if said is Says.YES and not find(reply.message or Message(), zone, SOA):
            said = Says.UNCLEAR
        if said is not Says.YES:
            other = world.resolver.wire.ask(address, zone, A, server)
            heard.asked.append(other.asked)
            also = meaning(other.message, zone)
            said = Says.NO if said is also is Says.NO else Says.UNCLEAR
        heard.said.append(said)
    return heard


def judge_server(world: World, record: Record, name: Name) -> Judgement:
    server, zone = name.canonicalize(), record.owner
    if world.obstacle:
        return look_again(world.obstacle)
    addresses, problem = addresses_of(world, server)
    if problem:
        return about_the_zone(world, zone, problem)
    if not addresses:
        return look_again(f"{bare(server)} exists, without an address to ask")
    heard = hear(world, server, addresses, zone)
    if heard.all_say(Says.YES):
        return in_use(f"answers for {bare(zone)}", tuple(heard.asked))
    if heard.all_say(Says.NO):
        return without_the_zone(world, zone, server, addresses, heard)
    why = f"asked for {bare(zone)}, {bare(server)} says: {heard.answers}"
    return look_again(why, tuple(heard.asked))


def names_at_stake(world: World, zone: Name) -> tuple[Name, ...]:
    """A list with names below a delegation says that the delegation is needed."""
    return () if zone == world.zone.name else (zone,)


def about_the_zone(world: World, zone: Name, server_is: Judgement) -> Judgement:
    if not server_is.is_stray:
        return server_is
    names = names_at_stake(world, zone)
    return judged(world, Proof(server_is.why, server_is.asked, names, server_is.claim))


def without_the_zone(
    world: World, zone: Name, server: Name, addresses: tuple[str, ...], heard: Hearing
) -> Judgement:
    """Some balancers know a few names and refuse the zone, so those names are asked too."""
    used = list(dict.fromkeys((*world.zone.used_below(zone), *world.mine.listed_below(zone))))
    below = Hearing()
    for name in used[:MOST_NAMES]:
        for address in addresses[:MOST_ADDRESSES]:
            reply = world.resolver.wire.ask(address, name, A, server)
            below.asked.append(reply.asked)
            below.said.append(meaning(reply.message, name))
    proof = (*heard.asked, *below.asked)
    if Says.YES in below.said:
        return in_use(f"refuses {bare(zone)} itself, and answers for names below it", proof)
    knows_zones = bool(WHOLE_ZONES.fullmatch(bare(server)))
    others = others_of(world, zone, server)
    tail = "Other name servers do" if world.is_served(zone) else "No name server of the zone does"
    why = f"{bare(server)} does not know the zone {bare(zone)}, it says: {heard.answers}. {tail}"
    names = (*names_at_stake(world, zone), server)
    doubts = {
        "It is your own server and may only answer inside": is_your_own(world, server, addresses),
        f"Nothing was heard of {others}, which the zone also has": others,
        "Your own resolver does find the zone": world.resolver.own_finds_zone(zone),
        "It may still know names below it": not knows_zones and not below.all_say(Says.NO),
        "Not every name below it was asked": not knows_zones and len(used) > MOST_NAMES,
    }
    return judged(world, Proof(why, proof, names, doubts=holding(doubts)))


def others_of(world: World, zone: Name, server: Name) -> str | None:
    """Another server of the same zone that cannot be heard. One that is gone counts as heard."""
    for record in world.zone.at(zone):
        if record.kind != "NS" or isinstance(record.data, Name):
            continue
        other = target(record.data)
        if other == server:
            continue
        addresses, _ = addresses_of(world, other)
        if not addresses:
            if world.is_own(other) or world.resolver.look(other, A).state is not State.GONE:
                return bare(other)
        elif Says.UNCLEAR in hear(world, other, addresses, zone).said:
            return bare(other)
    return None


def is_your_own(world: World, server: Name, addresses: tuple[str, ...]) -> bool:
    return server.is_subdomain(world.zone.name) or any(
        world.mine.has_address(address) for address in addresses
    )
