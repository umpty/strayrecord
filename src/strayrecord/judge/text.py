"""Judges texts: who may send mail, where reports go, and proofs of ownership."""

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import replace

import dns.exception
import dns.name
import dns.rdatatype
from dns.name import Name
from dns.rdtypes.txtbase import TXTBase

from strayrecord.judge.address import judge_network
from strayrecord.judge.name import along, follow, look_at
from strayrecord.judge.way import Seen, Step, Way
from strayrecord.judge.world import World
from strayrecord.mine import Network
from strayrecord.model import Judgement, Verdict, bare, cannot_tell, in_use, look_again
from strayrecord.show import form, proof_for, text_of

A = dns.rdatatype.A
MX = dns.rdatatype.MX
TXT = dns.rdatatype.TXT
MOST_LOOKUPS = 10
NAMED = {"include", "redirect", "a", "mx", "exists", "ptr"}
KNOWN = NAMED | {"ip4", "ip6", "all"}
MAIL = re.compile(r"mailto:[^@,;\s]+@([^,;!\s]+)", re.IGNORECASE)
SITE = re.compile(r"https://([^/:,;?#\s]+)", re.IGNORECASE)
TERM = re.compile(r"[+?~-]?([a-z0-9]+)([:=/]?)(.*)", re.IGNORECASE)


def judge_text(world: World, way: Way, data: TXTBase) -> Judgement:
    text = text_of(data)
    known = form(text)
    if known == "SPF":
        return together(Senders(world).parts(text, way), "nobody else sends mail")
    if known in {"DMARC", "TLS reports"}:
        return together(reports(world, way, text), "no reports go elsewhere")
    return cannot_tell(purpose(text, known))


def purpose(text: str, known: str | None) -> str:
    """Why nobody can say from outside whether a text is still needed."""
    if known == "DKIM key":
        if re.search(r"\bp=\s*(?:;|$)", text):
            return "a key that was withdrawn on purpose"
        return "nobody can see whether mail is still signed with this key"
    if known:
        return f"nobody can see whether {known} is still used"
    if service := proof_for(text):
        return f"only {service} knows whether it still looks at it"
    return "a text of which the purpose is not known"


def together(parts: Iterator[Judgement], when_none: str) -> Judgement:
    """One verdict on a text of parts. A stray part does not make the rest of the text stray."""
    every = list(parts)
    lost = [one for one in every if one.is_stray]
    if lost:
        return Judgement(
            Verdict.STRAY,
            "; ".join(dict.fromkeys(f"only {one.part}: {one.why}" for one in lost)),
            part=", ".join(dict.fromkeys(one.part or "" for one in lost)),
            claim=next((one.claim for one in lost if one.claim), None),
            asked=tuple(asked for one in lost for asked in one.asked),
            seems_gone=True,
        )
    doubtful = [one for one in every if not one.settled]
    if doubtful:
        return look_again(
            "; ".join(dict.fromkeys(f"{one.part}: {one.why}" for one in doubtful)),
            tuple(asked for one in doubtful for asked in one.asked),
            part=", ".join(dict.fromkeys(one.part or "" for one in doubtful)),
            claim=next((one.claim for one in doubtful if one.claim), None),
            seems_gone=any(one.seems_gone for one in doubtful),
        )
    if not every:
        return in_use(f"says that {when_none}")
    if all(one.verdict is Verdict.IN_USE for one in every):
        return in_use("every part of it is yours")
    return cannot_tell("every part of it exists. Whether you still use it cannot be seen")


def domain(text: str) -> Name | None:
    try:
        return dns.name.from_text(text).canonicalize()
    except dns.exception.DNSException, UnicodeError:
        return None


def reports(world: World, way: Way, text: str) -> Iterator[Judgement]:
    """The places outside the zone that get reports. Whose mailbox it is, is never shown."""
    for found in (*MAIL.finditer(text), *SITE.finditer(text)):
        name = domain(found[1])
        part = f"reports to {'?' if name is None else bare(name)}"
        if name is None:
            yield look_again("it is not a name", part=part)
        elif world.is_own(name):
            if world.zone.find(name) is None:
                yield replace(follow(world, way, name), part=part)
        else:
            sight, problem = look_at(
                world, way, name, MX if found[0].lower().startswith("m") else A
            )
            seen = cannot_tell("exists", sight.asked) if sight else None
            yield replace(problem or seen or cannot_tell("exists"), part=part)


def network_in(value: str) -> Network | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class Senders:
    """Walks through a list of senders and the lists that it includes."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.lookups = 0
        self.seen: set[Name] = set()

    def parts(self, text: str, way: Way, path: str = "") -> Iterator[Judgement]:
        for term in text.split()[1:]:
            found = TERM.fullmatch(term)
            if found is None:
                yield look_again("it cannot be read", part=f"{path}a part of the text")
                continue
            word, value = found[1].lower(), found[3]
            if word not in KNOWN and found[2] != "=" and not path:
                yield look_again("receivers do not know it", part="a part of the text")
            elif word in {"ip4", "ip6"}:
                if not path:
                    yield self.network(way, word, value)
            elif word in NAMED:
                yield from self.name(word, value if found[2] in {":", "="} else "", way, path)

    def network(self, way: Way, word: str, value: str) -> Judgement:
        network = network_in(value)
        if network is None:
            return look_again("it is not an address or a network", part=word)
        shown = str(network.network_address) if network.num_addresses == 1 else str(network)
        return replace(judge_network(self.world, way, network), part=f"{word}:{shown}")

    def name(self, word: str, value: str, way: Way, path: str) -> Iterator[Judgement]:
        self.lookups += 1
        value = value.partition("/")[0]
        if not value:
            return
        name = domain(value)
        part = f"{path}{word}:{'?' if name is None else bare(name)}"
        if self.lookups > MOST_LOOKUPS:
            if self.lookups == MOST_LOOKUPS + 1:
                yield look_again(
                    f"receivers stop after {MOST_LOOKUPS} lookups, and so does this", part=part
                )
        elif "%" in value:
            yield look_again("it has a macro, which is not followed", part=f"{path}{word}")
        elif name is None:
            yield look_again("it is not a name", part=part)
        elif word in {"include", "redirect"}:
            yield from self.included(name, way, part)
        elif self.world.is_own(name):
            there = word == "a" or self.world.zone.find(name) is None
            here = follow(self.world, way, name) if there else cannot_tell("in the zone")
            yield replace(here, part=part)
        else:
            sight, problem = look_at(self.world, way, name, MX if word == "mx" else A)
            yield replace(problem or cannot_tell("exists", sight.asked if sight else ()), part=part)

    def included(self, name: Name, way: Way, part: str) -> Iterator[Judgement]:
        if name in self.seen:
            yield look_again("it was included before", part=part)
            return
        self.seen.add(name)
        if self.world.is_own(name):
            here = self.world.zone.find(name)
            if here is None:
                yield replace(follow(self.world, way, name), part=part)
                return
            texts = [text_of(one.data) for one in here if isinstance(one.data, TXTBase)]
            shown = tuple(one.data for one in here if isinstance(one.data, TXTBase))
            way = way.to(Step(name, Seen.THIS, TXT, shown))
        else:
            sight, problem = look_at(self.world, way, name, TXT)
            if sight is None:
                yield replace(problem or look_again("it was not looked at"), part=part)
                return
            texts = [text_of(one) for one in sight.data]
            way = along(way, sight)
        lists = [text for text in texts if form(text) == "SPF"]
        if len(lists) != 1:
            yield look_again(
                f"it has {len(lists) or 'no'} lists of senders, so receivers refuse the whole text",
                part=part,
            )
            return
        yield replace(cannot_tell("exists"), part=part)
        yield from self.parts(lists[0], way, f"{part} > ")
