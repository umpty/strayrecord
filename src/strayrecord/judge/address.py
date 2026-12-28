"""Judges addresses by the list of the user and the lists of the providers."""

import ipaddress

from dns.rdata import Rdata

from strayrecord.judge.page import judge_page
from strayrecord.judge.proof import NotListed, Proof, judged
from strayrecord.judge.way import Way
from strayrecord.judge.world import World
from strayrecord.mine import Network
from strayrecord.model import Judgement, cannot_tell, in_use, look_again
from strayrecord.ranges import Holder, Use
from strayrecord.services import service_at
from strayrecord.wire import is_public

EXAMPLES = tuple(
    map(
        ipaddress.ip_network,
        ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "100::/64"),
    )
)


def judge_address(world: World, way: Way, data: Rdata) -> Judgement:
    address: str = data.address  # type: ignore[attr-defined]  # the kind has it
    network = ipaddress.ip_network(address)
    service = service_at(address)
    if service and way.page_of and not world.mine.has(network):
        return judge_page(world, way, service, (address,))
    return judge_network(world, way, network)


def judge_network(world: World, way: Way, network: Network) -> Judgement:
    """The verdict on one address, or on a network as a whole."""
    if world.mine.has(network):
        return in_use("in your list")
    if any(network.version == one.version and network.subnet_of(one) for one in EXAMPLES):  # type: ignore[arg-type]  # the versions are the same
        return cannot_tell("an address for examples, often a placeholder")
    if not is_public(str(network.network_address)):
        return look_again("an address that is not on the internet, and it is not in your list")
    if world.mine.touches(network):
        return look_again("only a part of it is in your list")
    return judge_holder(world, way, world.ranges.holder(network) if world.ranges else None)


def judge_holder(world: World, way: Way, holder: Holder | None) -> Judgement:
    if holder and holder.use is Use.SHARED:
        return cannot_tell(f"{holder} answers there for many customers")
    if holder and holder.use is Use.ITS_OWN:
        return cannot_tell(f"{holder} runs a service of its own there")
    return unlisted(world, way, f"{holder} rents it out" if holder else None)


def unlisted(world: World, way: Way, rented: str | None) -> Judgement:
    why = f"not in your {'complete ' if world.mine.is_complete else ''}list"
    if not world.mine.networks:
        why = "nothing is known about it"
    proof = Proof(
        why=f"{why}, {rented}" if rented else why,
        way=way,
        evidence=NotListed(),
        asked=(),
        claim=None,
        doubts=(),
    )
    return judged(world, proof)
