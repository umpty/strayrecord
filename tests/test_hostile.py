"""Answers that no honest server gives."""

import random

import dns.exception
import dns.message
import dns.name
import dns.rrset
import pytest
from dns.message import Message, QueryMessage
from tests.conftest import Shop
from tests.internet import CLOUD, WEB, answer_from, usual

from strayrecord.judge import judge
from strayrecord.judge.world import World
from strayrecord.mine import Mine
from strayrecord.resolve import Resolver
from strayrecord.wire import Wire
from strayrecord.zonefile import read_zone

ZONE = """$ORIGIN winkel.nl.
@ 60 SOA ns1 h 1 2 3 4 5
a CNAME gone.azurewebsites.net.
b CNAME chained.trafficmanager.net.
c MX 10 mail.google.com.
d NS ns-1.awsdns-01.com.
e TXT "v=spf1 include:_spf.supplier.nl include:_spf.google.com -all"
f TXT "v=DMARC1; rua=mailto:x@lapsed.org"
g CNAME nowhere
"""


class Spoiled(Wire):
    """Damages answers in every way that still arrives."""

    def __init__(self, seed: int) -> None:
        super().__init__(pause=0.0)
        self.zones = usual().zones
        self.chance = random.Random(seed)  # noqa: S311  # the same faults on every run

    def _send(self, address: str, query: QueryMessage) -> Message:
        if address not in self.zones:
            raise dns.exception.Timeout
        wire = bytearray(answer_from(self.zones[address], query).to_wire(max_size=65535))
        for _ in range(self.chance.choice((0, 0, 1, 2, 5))):
            wire[self.chance.randrange(2, len(wire))] = self.chance.randrange(256)
        return dns.message.from_wire(bytes(wire))


@pytest.mark.parametrize("seed", range(150))
def test_damaged_answers_never_stop_the_program(seed: int) -> None:
    zone = read_zone(ZONE, "file")
    world = World(zone, Mine(), None, Resolver(Spoiled(seed)))
    assert all(judge(world, record).why for record in zone.records)


def test_records_of_another_class_are_not_read(shop: Shop) -> None:
    def chaos(query: Message) -> Message:
        reply = answer_from(shop.internet.zones[CLOUD[0]], query)
        name = query.question[0].name
        if "now" in name.to_text():
            reply.answer = [dns.rrset.from_text(name, 60, "CH", "A", "x. 1234")]
        return reply

    for address in CLOUD:
        shop.internet.servers[address] = chaos
    found = shop.verdict("a CNAME now.azurewebsites.net.")
    assert (found["verdict"], found["settled"]) == ("not certain", False)


def test_a_name_without_room_for_another(shop: Shop) -> None:
    name = ".".join(["a", *["x" * 63] * 3, "y" * 38])
    shop.internet.zone("supplier.nl.", CLOUD, f"{name} A {WEB}\n")
    assert "exists" in shop.verdict(f"a CNAME {name}.supplier.nl.")["why"]


def test_a_fault_of_the_program_does_not_look_like_a_finding(
    shop: Shop, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError("a fault")

    monkeypatch.setattr("strayrecord.command.run_check", broken)
    monkeypatch.setattr("traceback.print_exc", lambda: None)
    assert "this is a fault of strayrecord" in shop.check("a A 1.2.3.4\n", code=3)
