"""The one place where a record is called stray, and everything that stands in the way of that.

A check hands in a proof. Every part of it has to be given, and a proof that leaves out a server, an
address or a name is refused as a fault of the program. What the own resolvers of the user say is
asked here, about every name on the way, so no check can forget it.
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import Enum, auto

import dns.name
import dns.rcode
import dns.rdatatype
from dns.message import Message
from dns.name import Name

from strayrecord.judge.way import Seen, Step, Way
from strayrecord.judge.world import World, looks_internal
from strayrecord.model import Asked, Judgement, Verdict, bare, look_again
from strayrecord.resolve import Hearing, Said, find, target
from strayrecord.wire import is_public

AZURE = r"ns\d+-\d+\.azure-dns\.(?:com|net|org|info)"
GOOGLE = r"ns-cloud-[a-e][1-4]\.googledomains\.com"
CLOUDFLARE = r"[a-z]+\.ns\.cloudflare\.com"
DIGITALOCEAN = r"ns[1-3]\.digitalocean\.com"
WHOLE_ZONES = re.compile(f"{AZURE}|{GOOGLE}|{CLOUDFLARE}|{DIGITALOCEAN}")
AWS = re.compile(r"ns-(0|[1-9]\d{0,3})\.awsdns-(\d\d)\.(com|net|org|co\.uk)")
AWS_ENDS = ("com", "net", "org", "co.uk")
AWS_FOR_EACH_END = 512
AWS_IN_A_DOMAIN = 8
FAILS_TOO = "Your own resolver fails on it, as it does on any zone without a server"


class IncompleteProof(Exception):  # noqa: N818  # it is a fault of a check and never of the input
    """A check says that something is gone and does not say of whom it heard that."""


def check_whole(hearings: tuple[Hearing, ...]) -> None:
    """Refuses what leaves out an address, so that it cannot pass as an answer."""
    if not hearings:
        raise IncompleteProof("no server was heard")
    for one in hearings:
        if set(one.said) != set(one.addresses):
            raise IncompleteProof(f"{one.server} has addresses of which nothing is told")


@dataclass(frozen=True, slots=True)
class NoSuchName:
    """Every server of the zone says that the name is not there."""

    hearings: tuple[Hearing, ...]

    def __post_init__(self) -> None:
        check_whole(self.hearings)

    def doubts(self, _: World, __: Way) -> Iterator[str]:
        for one in self.hearings:
            if not one.all_say(Said.NO):
                yield f"Not every address of {bare(one.server)} said so"


@dataclass(frozen=True, slots=True)
class NoSuchZone:
    """A name server does not have the zone, and this is what the others of the zone say."""

    server: Hearing
    others: tuple[Hearing, ...]

    def __post_init__(self) -> None:
        check_whole((self.server, *self.others))

    def doubts(self, world: World, way: Way) -> Iterator[str]:
        zone = way.record.owner
        named = {
            target(one.data)
            for one in world.zone.at(zone)
            if one.kind == "NS" and not isinstance(one.data, Name)
        }
        if named != {self.server.server, *(one.server for one in self.others)}:
            raise IncompleteProof(f"{zone} has name servers of which nothing is told")
        server = self.server.server
        if not self.server.all_say(Said.NO):
            yield f"Not every address of {bare(server)} said so"
        if server.is_subdomain(world.zone.name) or any(
            world.mine.has_address(one) for one in self.server.addresses
        ):
            yield "It is your own server and may only answer inside"
        if not hosts_whole_zones(bare(server)):
            yield "Some servers refuse a zone and still answer for names in it"
        for one in self.others:
            if not one.is_gone and not (one.all_say(Said.NO) or one.all_say(Said.YES)):
                yield f"Not enough was heard of {bare(one.server)}, which the zone also has"


@dataclass(frozen=True, slots=True)
class NoSuchPage:
    """A service shows its own page for names that it does not have."""

    service: str

    def doubts(self, _: World, __: Way) -> Iterator[str]:
        yield from ()


@dataclass(frozen=True, slots=True)
class NotListed:
    """An address that is not in the list of the user."""

    def doubts(self, world: World, _: Way) -> Iterator[str]:
        if not world.mine.networks:
            yield "There is no list of your addresses to compare it with"
        elif not world.mine.is_complete:
            yield "It is not known whether your list is complete"
        if world.ranges is None:
            yield "Without the lists of providers it can be a shared address"
        elif world.ranges.missing:
            yield f"It can be a shared address, without the list of {world.ranges.missing[0]}"


type Evidence = NoSuchName | NoSuchZone | NoSuchPage | NotListed


@dataclass(frozen=True, slots=True, kw_only=True)
class Proof:
    """Why something seems to be gone. Nothing in it can be left out."""

    why: str
    way: Way
    evidence: Evidence
    asked: tuple[Asked, ...]
    claim: str | None
    doubts: tuple[str, ...]


class Own(Enum):
    """What one of the own resolvers says about a name, next to what is seen from outside."""

    NOTHING = auto()
    THE_SAME = auto()
    SOMETHING_ELSE = auto()
    NO_ANSWER = auto()
    MAKES_UP_NAMES = auto()
    FAILS_ON_A_ZONE = auto()


def hosts_whole_zones(server: str) -> bool:
    """Whether a provider names its servers like this and lets them have whole zones only.

    AWS counts its servers through: 512 for each end, and eight in each domain. The first of each
    end is for private zones, about which it tells the internet nothing.
    """
    found = AWS.fullmatch(server)
    if found is None:
        return bool(WHOLE_ZONES.fullmatch(server))
    end, number = divmod(int(found[1]), AWS_FOR_EACH_END)
    return (
        number > 0
        and end < len(AWS_ENDS)
        and AWS_ENDS[end] == found[3]
        and number // AWS_IN_A_DOMAIN == int(found[2])
    )


def compared(world: World, step: Step, message: Message | None) -> Own:
    """One answer of one resolver. The code after an alias is about where that leads."""
    if message is None:
        return Own.NO_ANSWER
    if message.rcode() == dns.rcode.SERVFAIL and step.seen is Seen.DELEGATION:
        return Own.FAILS_ON_A_ZONE
    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return Own.NO_ANSWER
    alias = find(message, step.name, dns.rdatatype.CNAME)
    if step.seen is Seen.ALIAS and alias:
        same = target(alias[0]) == step.leads_to
        return Own.THE_SAME if same else Own.SOMETHING_ELSE
    if message.rcode() == dns.rcode.NXDOMAIN:
        return Own.NOTHING
    return Own.THE_SAME if is_the_same(world, step, message) else Own.SOMETHING_ELSE


def is_the_same(world: World, step: Step, message: Message) -> bool:
    data = find(message, step.name, step.kind)
    match step.seen:
        case Seen.NOTHING | Seen.ALIAS:
            return False
        case Seen.HIDDEN_ALIAS:
            return not message.answer
        case Seen.THIS:
            wanted = set(step.data)
            return not message.answer or bool(wanted & set(data))
        case Seen.ADDRESSES:
            return all(
                is_public(one.to_text())
                for rrset in message.answer
                if rrset.rdtype in {dns.rdatatype.A, dns.rdatatype.AAAA}
                for one in rrset
            )
        case Seen.DELEGATION:
            return not data or world.is_served(step.name)


def own_words(world: World, way: Way) -> Iterator[tuple[Step, Own]]:
    """What every own resolver says about every name on the way."""
    for step in dict.fromkeys(way.steps):
        for resolver, message in world.resolver.own_answers(step.name, step.kind):
            said = compared(world, step, message)
            if said is not Own.THE_SAME and resolver in world.resolver.liars:
                said = Own.MAKES_UP_NAMES
            yield step, said


def doubts_of_the_network(world: World, words: list[tuple[Step, Own]]) -> Iterator[str]:
    if not world.resolver.own:
        yield "Your own resolver is not known, so name a good one with --resolver"
    texts = {
        Own.SOMETHING_ELSE: "Your own resolver knows {}, so it may exist inside this network",
        Own.NO_ANSWER: "Your own resolver gives no answer about {}, which may exist inside this "
        "network",
        Own.MAKES_UP_NAMES: "Your own resolver makes up names, so name a good one with --resolver",
    }
    for step, said in words:
        if said in texts:
            yield texts[said].format(bare(step.name))


def doubts_of_the_list(world: World, way: Way) -> Iterator[str]:
    """A name in the list is needed, and so is a delegation with names of the list below it."""
    for name in way.names:
        is_own_name = name == way.record.owner and way.record.kind not in {"NS", "DNAME"}
        only_itself = is_own_name or name == world.zone.name
        if world.mine.has_name(name) if only_itself else world.mine.covers(name):
            yield f"But {bare(name)} is in your list"


def doubts_about(world: World, proof: Proof, words: list[tuple[Step, Own]]) -> Iterator[str]:
    if world.obstacle and not isinstance(proof.evidence, NotListed):
        yield world.obstacle
    yield from doubts_of_the_list(world, proof.way)
    for name in proof.way.names:
        if name != proof.way.record.owner and looks_internal(below(world, name)):
            yield "It looks like a name from inside a network"
    yield from proof.doubts
    yield from proof.evidence.doubts(world, proof.way)
    yield from doubts_of_the_network(world, words)


def below(world: World, name: Name) -> Name:
    """Only the part of a name that the zone did not choose for itself."""
    if name.is_subdomain(world.zone.name):
        return name.relativize(world.zone.name).concatenate(dns.name.root)
    return name


def judged(world: World, proof: Proof) -> Judgement:
    """Stray when nothing is left to doubt, and otherwise something to look at."""
    words = list(own_words(world, proof.way))
    doubt = next(doubts_about(world, proof, words), None)
    why = proof.why
    if any(said is Own.FAILS_ON_A_ZONE for _, said in words):
        why = f"{why}. {FAILS_TOO}"
    if doubt:
        return look_again(f"{why}. {doubt}", proof.asked, claim=proof.claim, seems_gone=True)
    return Judgement(Verdict.STRAY, why, claim=proof.claim, asked=proof.asked, seems_gone=True)


def holding(doubts: Mapping[str, object]) -> tuple[str, ...]:
    """The doubts that hold."""
    return tuple(doubt for doubt, holds in doubts.items() if holds)
