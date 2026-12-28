"""Judges addresses by the list of the user and the lists of the providers."""

import ipaddress

from dns.rdata import Rdata

from strayrecord.judge.world import World
from strayrecord.mine import Network
from strayrecord.model import Judgement, Record, cannot_tell, in_use, look_again, stray
from strayrecord.page import judge_page
from strayrecord.ranges import Holder, Use
from strayrecord.services import service_at
from strayrecord.wire import is_public

EXAMPLES = tuple(
    map(
        ipaddress.ip_network,
        ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "100::/64"),
    )
)


def judge_address(world: World, record: Record, data: Rdata) -> Judgement:
    address: str = data.address  # type: ignore[attr-defined]  # the kind has it
    network = ipaddress.ip_network(address)
    service = service_at(address)
    if service and not world.mine.has(network):
        return judge_page(world.pages, record.owner, service, (address,))
    return judge_network(world, network)


def judge_network(world: World, network: Network) -> Judgement:
    """The verdict on one address, or on a network as a whole."""
    if world.mine.has(network):
        return in_use("in your list")
    if any(network.version == one.version and network.subnet_of(one) for one in EXAMPLES):  # type: ignore[arg-type]  # the versions are the same
        return cannot_tell("an address for examples, often a placeholder")
    if not is_public(str(network.network_address)):
        return look_again("an address that is not on the internet, and it is not in your list")
    if world.mine.touches(network):
        return look_again("only a part of it is in your list")
    return judge_holder(world, world.ranges.holder(network) if world.ranges else None)


def judge_holder(world: World, holder: Holder | None) -> Judgement:
    if holder and holder.use is Use.SHARED:
        return cannot_tell(f"{holder} answers there for many customers")
    if holder and holder.use is Use.ITS_OWN:
        return cannot_tell(f"{holder} runs a service of its own there")
    return unlisted(world, f"{holder} rents it out" if holder else None)


def unlisted(world: World, rented: str | None) -> Judgement:
    tail = f", {rented}" if rented else ""
    if not world.mine.networks:
        return look_again(f"there is no list of your addresses to compare it with{tail}")
    if not world.mine.is_complete:
        return look_again(f"not in your list{tail}. It is not known whether your list is complete")
    if world.ranges is None:
        return look_again("not in your list, and without the ranges it can be a shared address")
    return stray(f"not in your complete list{tail}")
