"""Finds out from the name servers themselves whether a name exists.

A resolver in between can be wrong, can hide names or can make them up. So the way starts at the
root, and only what the servers of a zone say about that zone counts.
"""

import random
import secrets
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from functools import partial

import dns.flags
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
from dns.message import Message
from dns.name import Name
from dns.rdata import Rdata
from dns.rdatatype import RdataType
from dns.rrset import RRset

from strayrecord.model import Asked, bare
from strayrecord.wire import NO_IPV6, Wire

A = dns.rdatatype.A
AAAA = dns.rdatatype.AAAA
CNAME = dns.rdatatype.CNAME
NS = dns.rdatatype.NS
SOA = dns.rdatatype.SOA
TXT = dns.rdatatype.TXT
ROOT = dns.name.root
NOBODY = "192.0.2.53"
ROOT_SERVERS = {
    "a": "198.41.0.4",
    "b": "170.247.170.2",
    "c": "192.33.4.12",
    "d": "199.7.91.13",
    "e": "192.203.230.10",
    "f": "192.5.5.241",
    "g": "192.112.36.4",
    "h": "198.97.190.53",
    "i": "192.36.148.17",
    "j": "192.58.128.30",
    "k": "193.0.14.129",
    "l": "199.7.83.42",
    "m": "202.12.27.33",
}
ROOTS_ON_IPV6 = ("2001:503:ba3e::2:30", "2001:7fd::1")
MOST_STEPS = 16
MOST_ALIASES = 10
MOST_LEVELS = 5
DEEPEST = 3
MOST_SERVERS = 6
MOST_NAMED = 20
MOST_ADDRESSES = 6
ROOTS_TO_TRY = 4
PRIVATE_ENDS = {
    b"corp",
    b"example",
    b"home",
    b"internal",
    b"intern",
    b"intranet",
    b"invalid",
    b"lan",
    b"local",
    b"localdomain",
    b"localhost",
    b"private",
    b"test",
}


class State(Enum):
    """What there is at a name."""

    FOUND = auto()
    EMPTY = auto()
    GONE = auto()
    UNKNOWN = auto()


class Said(Enum):
    """What one address of a server says to a question, or why it says nothing."""

    YES = auto()
    NO = auto()
    UNCLEAR = auto()
    NO_IPV6 = auto()
    NOT_ASKED = auto()


@dataclass(frozen=True, slots=True)
class Hearing:
    """What every address of one server says. A server that is gone has no address."""

    server: Name
    addresses: tuple[str, ...]
    said: Mapping[str, Said]
    is_gone: bool = False

    def all_say(self, wanted: Said) -> bool:
        """Where this machine has no IPv6, the other addresses of the server speak for it."""
        heard = [one for one in self.said.values() if one is not Said.NO_IPV6]
        return bool(heard) and all(one is wanted for one in heard)


@dataclass(frozen=True, slots=True)
class Sight:
    """What the name servers of a name say about it."""

    state: State
    name: Name
    why: str = ""
    zone: Name = ROOT
    data: tuple[Rdata, ...] = ()
    asked: tuple[Asked, ...] = ()
    aliases: tuple[Name, ...] = ()
    hearings: tuple[Hearing, ...] = ()


@dataclass(frozen=True, slots=True)
class Server:
    """A name server, with the addresses that are known without looking for them."""

    name: Name
    addresses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Cut:
    """A zone and the servers that the zone above names for it."""

    zone: Name
    servers: tuple[Server, ...]


@dataclass(frozen=True, slots=True)
class Walk:
    """Where the way from the root ended: with a message of the zone, or with a reason."""

    cut: Cut
    message: Message | None
    asked: tuple[Asked, ...] = ()
    why: str = ""


ROOT_CUT = Cut(
    ROOT,
    tuple(
        Server(dns.name.from_text(f"{letter}.root-servers.net."), (address,))
        for letter, address in ROOT_SERVERS.items()
    ),
)


def of_the_internet(section: list[RRset]) -> Iterator[RRset]:
    """Records of other classes have the same types and hold something else."""
    return (rrset for rrset in section if rrset.rdclass == dns.rdataclass.IN)


def find(message: Message, owner: Name, kind: RdataType) -> tuple[Rdata, ...]:
    for rrset in of_the_internet(message.answer):
        if rrset.name == owner and rrset.rdtype == kind:
            return tuple(rrset)
    return ()


def target(data: Rdata) -> Name:
    """The name that an alias or a name server record points to."""
    name: Name = data.target  # type: ignore[attr-defined]  # only called for types that have one
    return name.canonicalize()


def denial(message: Message, zone: Name, name: Name) -> Name | None:
    """The zone whose start of authority says that there is nothing here."""
    for rrset in of_the_internet(message.authority):
        if rrset.rdtype == SOA and name.is_subdomain(rrset.name) and rrset.name.is_subdomain(zone):
            return rrset.name
    return None


def is_answer(message: Message, zone: Name, name: Name, kind: RdataType) -> bool:
    """Whether a server of the zone said something about the name that holds."""
    if not message.flags & dns.flags.AA:
        return False
    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return False
    if find(message, name, kind) or find(message, name, CNAME):
        return True
    return denial(message, zone, name) is not None


def is_denied(message: Message, name: Name) -> bool:
    """The name itself does not exist. After an alias, the code is about what that leads to."""
    return message.rcode() == dns.rcode.NXDOMAIN and not find(message, name, CNAME)


def referral(message: Message, zone: Name, name: Name) -> Cut | None:
    """The zone below this one that the server points to."""
    if message.rcode() != dns.rcode.NOERROR or message.answer:
        return None
    for rrset in of_the_internet(message.authority):
        below = rrset.name.canonicalize()
        if (
            rrset.rdtype == NS
            and below != zone
            and below.is_subdomain(zone)
            and name.is_subdomain(below)
        ):
            names = sorted(set(map(target, rrset)))
            return Cut(below, tuple(Server(one, glue(message, one, zone)) for one in names))
    return None


def glue(message: Message, server: Name, zone: Name) -> tuple[str, ...]:
    """The addresses that come along, when the server that gives them may speak about them."""
    if not server.is_subdomain(zone):
        return ()
    return tuple(
        record.to_text()
        for kind in (A, AAAA)
        for rrset in of_the_internet(message.additional)
        if rrset.name == server and rrset.rdtype == kind
        for record in rrset
    )


@dataclass
class Resolver:
    """Looks up names from the root down, and remembers what it saw during one round."""

    wire: Wire
    own: Sequence[str] = ()
    liars: frozenset[str] = frozenset()
    _cuts: dict[Name, Cut] = field(default_factory=lambda: {ROOT: ROOT_CUT})
    _sights: dict[tuple[Name, RdataType], Sight] = field(default_factory=dict)
    _said: dict[tuple[str, Name, RdataType], Message | None] = field(default_factory=dict)
    _wild: dict[Name, bool] = field(default_factory=dict)

    def obstacle(self) -> str | None:
        """Why nothing can be proven from here, if that is so."""
        if self.wire.ask_own(NOBODY, ROOT, SOA).message:
            return (
                "something in this network answers DNS questions in place of the servers "
                "they are meant for, so no answer is proof"
            )
        self.wire.has_ipv6 = any(
            self.wire.ask(address, ROOT, SOA).message for address in ROOTS_ON_IPV6
        )
        for server in ROOT_CUT.servers[:ROOTS_TO_TRY]:
            reply = self.wire.ask(server.addresses[0], ROOT, SOA, server.name)
            if reply.message and is_answer(reply.message, ROOT, ROOT, SOA):
                return None
        return "no root server of the DNS can be reached from here. Port 53 may be closed"

    def check_own(self) -> None:
        """Finds out which own resolvers say of every name that it exists."""
        nobody = beside(dns.name.from_text("com."))
        self.liars = frozenset(
            address
            for address, message in self.own_answers(nobody, A)
            if message and message.rcode() == dns.rcode.NOERROR
        )

    def own_answers(self, name: Name, kind: RdataType) -> list[tuple[str, Message | None]]:
        """What every own resolver says, because each can know another part of the network."""
        for address in self.own:
            if (address, name, kind) not in self._said:
                self._said[address, name, kind] = self.wire.ask_own(address, name, kind).message
        return [(address, self._said[address, name, kind]) for address in self.own]

    def look(self, name: Name, kind: RdataType) -> Sight:
        """Follows a name to where it ends."""
        aliases: list[Name] = []
        current = name.canonicalize()
        while True:
            sight = self._see(current, kind)
            if sight.state is not State.FOUND or sight.data[0].rdtype == kind:
                return replace(sight, aliases=tuple(aliases))
            aliases.append(current)
            current = target(sight.data[0])
            if current in aliases or len(aliases) > MOST_ALIASES:
                why = f"{bare(name)} is an alias that leads around in a circle"
                return Sight(State.UNKNOWN, current, why, aliases=tuple(aliases))

    def addresses(self, name: Name, depth: int = 0) -> tuple[str, ...]:
        """All addresses of a name server, without proof when there are none."""
        every: list[str] = []
        for kind in (A, AAAA):
            current = name
            for _ in range(MOST_ALIASES):
                message = self._walk(current, kind, depth).message
                if message is None:
                    break
                if found := find(message, current, kind):
                    every += [record.to_text() for record in found]
                    break
                alias = find(message, current, CNAME)
                if not alias:
                    break
                current = target(alias[0])
        return tuple(every)

    def exists_for_every_name(self, name: Name) -> bool:
        """Whether any other name beside this one exists too, because of a wildcard."""
        parent = name.parent()
        if parent not in self._wild:
            try:
                sight = self._see(beside(parent), A)
            except dns.name.NameTooLong:
                return False
            self._wild[parent] = sight.state in {State.FOUND, State.EMPTY}
        return self._wild[parent]

    def serves(self, zone: Name) -> bool:
        """Whether some server of the zone answers for it."""
        message = self._walk(zone, SOA, 0).message
        return message is not None and bool(find(message, zone, SOA))

    def _see(self, name: Name, kind: RdataType) -> Sight:
        known = self._sights.get((name, kind))
        if known is None:
            known = self._sights[name, kind] = self._fresh(name, kind)
        return known

    def _fresh(self, name: Name, kind: RdataType) -> Sight:
        walk = self._walk(name, kind, 0)
        if walk.message is None:
            return Sight(State.UNKNOWN, name, walk.why, walk.cut.zone, asked=walk.asked)
        if is_denied(walk.message, name):
            return self._make_sure(walk, name)
        data = find(walk.message, name, kind) or find(walk.message, name, CNAME)
        state = State.FOUND if data else State.EMPTY
        return Sight(state, name, zone=walk.cut.zone, data=data, asked=walk.asked)

    def _nearest(self, name: Name) -> Cut:
        while name not in self._cuts:
            name = name.parent()
        return self._cuts[name]

    def _walk(self, name: Name, kind: RdataType, depth: int) -> Walk:
        cut = self._nearest(name)
        if is_private(name):
            end = name.labels[-2].decode("ascii", "replace")
            why = (
                f"{bare(name)} ends in .{end}, which only exists inside networks. It was not asked"
            )
            return Walk(cut, None, why=why)
        for _ in range(MOST_STEPS):
            walk = self._first(cut, name, kind, depth)
            below = referral(walk.message, cut.zone, name) if walk.message else None
            if below is None:
                return walk
            cut = self._cuts[below.zone] = below
        return Walk(cut, None, why=f"the way to {bare(name)} is too long")

    def _first(self, cut: Cut, name: Name, kind: RdataType, depth: int) -> Walk:
        """The first message from the servers of a zone that can be used."""
        asked: list[Asked] = []
        for server, address in self._places(cut, depth):
            reply = self.wire.ask(address, name, kind, server.name)
            asked.append(reply.asked)
            if reply.message and (
                is_answer(reply.message, cut.zone, name, kind)
                or referral(reply.message, cut.zone, name)
            ):
                return Walk(cut, reply.message, tuple(asked))
            if len(asked) == MOST_SERVERS:
                break
        if not asked:
            return Walk(cut, None, why=f"the name servers of {called(cut.zone)} have no address")
        said = " and ".join(sorted({one.answer for one in asked}))
        why = (
            f"{bare(name)} cannot be looked up, the name servers of {called(cut.zone)} say: {said}"
        )
        return Walk(cut, None, tuple(asked), why)

    def _places(self, cut: Cut, depth: int) -> Iterator[tuple[Server, str]]:
        """One address of every server, and then the others."""
        servers = list(cut.servers)
        random.shuffle(servers)
        others = []
        for server in servers:
            addresses = server.addresses
            if not addresses and depth < DEEPEST:
                addresses = self.addresses(server.name, depth + 1)
            if addresses:
                yield server, addresses[0]
                others += [(server, address) for address in addresses[1:]]
        yield from others

    def _make_sure(self, walk: Walk, name: Name) -> Sight:
        """Lets every server of the zone say it, for each type, before a name is called gone."""
        cut = walk.cut
        zone = (walk.message and denial(walk.message, cut.zone, name)) or cut.zone
        asked: list[Asked] = []

        def unknown(why: str) -> Sight:
            return Sight(State.UNKNOWN, name, why, zone, asked=tuple(asked))

        if len(cut.servers) > MOST_NAMED:
            return unknown(f"{called(zone)} has too many name servers to ask them all")
        hearings = []
        for server in cut.servers:
            addresses = server.addresses or self.addresses(server.name, 1)
            heard = hear(
                server.name,
                addresses,
                partial(self._denies, server=server.name, zone=cut.zone, name=name, asked=asked),
            )
            if Said.YES in heard.said.values():
                return unknown(
                    f"the name servers of {called(zone)} do not agree about {bare(name)}"
                )
            hearings.append(heard)
        count = len(hearings)
        sure = sum(one.all_say(Said.NO) for one in hearings)
        if sure < count:
            return unknown(
                f"{bare(name)} does not exist according to {sure} of the "
                f"{count} name servers of {called(zone)}, and the others were not heard"
            )
        speakers = {1: "its only name server says", 2: "both name servers say"}
        gone = bare(self._highest(cut, zone, name))
        why = f"{gone} does not exist, {speakers.get(count, f'all {count} name servers say')} so"
        return Sight(State.GONE, name, why, zone, asked=tuple(asked), hearings=tuple(hearings))

    def _denies(
        self, address: str, server: Name, zone: Name, name: Name, asked: list[Asked]
    ) -> Said:
        """What one address says.

        Some servers deny a name for one type and have it for another, so all that matter are asked.
        """
        for kind in (A, AAAA, TXT):
            reply = self.wire.ask(address, name, kind, server)
            if reply.asked.answer == NO_IPV6:
                return Said.NO_IPV6
            asked.append(reply.asked)
            if reply.message is None or not is_answer(reply.message, zone, name, kind):
                return Said.UNCLEAR
            if not is_denied(reply.message, name):
                return Said.YES
        return Said.NO

    def _highest(self, cut: Cut, zone: Name, name: Name) -> Name:
        """The first name below the zone that does not exist, which says more than the last."""
        first = len(zone.labels) + 1
        for length in range(first, min(first + MOST_LEVELS, len(name.labels))):
            above = name.split(length)[1]
            message = self._first(cut, above, A, 0).message
            if message and is_answer(message, cut.zone, above, A) and is_denied(message, above):
                return above
        return name


def is_private(name: Name) -> bool:
    """Whether a name has an end that the internet does not have, so nobody there has to see it."""
    return len(name.labels) > 1 and name.labels[-2].lower() in PRIVATE_ENDS


def hear(server: Name, addresses: tuple[str, ...], ask: Callable[[str], Said]) -> Hearing:
    """Asks every address of a server, up to a number. The rest is told as not asked."""
    said = {
        address: ask(address) if place < MOST_ADDRESSES else Said.NOT_ASKED
        for place, address in enumerate(addresses)
    }
    return Hearing(server, addresses, said)


def called(zone: Name) -> str:
    return "the root" if zone == ROOT else bare(zone)


def beside(parent: Name) -> Name:
    """A name that nobody made."""
    return dns.name.Name((secrets.token_hex(12).encode(), *parent.labels))


def own_resolvers() -> list[str]:
    """The resolvers that this machine uses."""
    import dns.resolver  # noqa: PLC0415  # it is slow to load and not always needed

    try:
        found = dns.resolver.Resolver().nameservers
    except dns.resolver.NoResolverConfiguration:
        return []
    return [one for one in found if isinstance(one, str)]
