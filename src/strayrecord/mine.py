"""The list of what somebody has: addresses, networks and names."""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

import dns.exception
import dns.name
from dns.name import Name

ONLY_A_TOP = 2

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ListError(Exception):
    """An entry of the list cannot be read, with the reason for the user."""


@dataclass(frozen=True, slots=True)
class Mine:
    """What is on the list, and whether its owner says that nothing is missing."""

    networks: tuple[Network, ...] = ()
    names: frozenset[Name] = frozenset()
    below: frozenset[Name] = frozenset()
    is_complete: bool = False

    def has(self, network: Network) -> bool:
        return any(
            network.version == own.version and network.subnet_of(own)  # type: ignore[arg-type]  # the versions are the same
            for own in self.networks
        )

    def has_address(self, address: str) -> bool:
        return self.has(ipaddress.ip_network(address))

    def touches(self, network: Network) -> bool:
        return any(
            network.version == own.version and network.overlaps(own) for own in self.networks
        )

    def covers(self, name: Name) -> bool:
        """Whether the list has this name, or something below it that would be lost with it."""
        return self.has_name(name) or any(
            one.is_subdomain(name) for one in (*self.names, *self.below)
        )

    def listed_below(self, name: Name) -> list[Name]:
        return sorted(one for one in self.names if one.is_subdomain(name))

    def has_name(self, name: Name) -> bool:
        name = name.canonicalize()
        return name in self.names or any(
            name != above and name.is_subdomain(above) for above in self.below
        )


def read_list(entries: Iterable[str], *, is_complete: bool = False) -> Mine:
    networks: list[Network] = []
    names: set[Name] = set()
    below: set[Name] = set()
    for entry in entries:
        if ":" in entry or entry.replace(".", "").replace("/", "").isdigit():
            networks.append(network_of(entry))
        elif entry.startswith("*."):
            below.add(name_of(entry[2:]))
        else:
            names.add(name_of(entry))
    return Mine(tuple(networks), frozenset(names), frozenset(below), is_complete)


def network_of(entry: str) -> Network:
    try:
        return ipaddress.ip_network(entry)
    except ValueError as error:
        raise ListError(f"{entry!r} is not an address or a network: {error}") from None


def name_of(entry: str) -> Name:
    try:
        name = dns.name.from_text(entry)
    except (dns.exception.DNSException, UnicodeError) as error:
        raise ListError(f"{entry!r} is not a name: {error}") from None
    if len(name.labels) <= ONLY_A_TOP or not entry.isprintable():
        raise ListError(f"{entry!r} is not an address, a network or a name with a dot in it")
    return name.canonicalize()


def entries_in(text: str) -> list[str]:
    """The words of a file, without what stands behind a #."""
    return [word for line in text.splitlines() for word in line.partition("#")[0].split()]
