import errno
import time

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from dns.message import Message
from tests.internet import CLOUD, answer_from, is_silent, usual

from strayrecord.resolve import Resolver, State, glue, own_resolvers
from strayrecord.wire import GIVE_UP_AFTER, NO_IPV6, NOT_AGAIN, Wire

A = dns.rdatatype.A
NAME = dns.name.from_text("now.azurewebsites.net.")


def test_an_old_server_is_asked_again_without_extensions() -> None:
    internet = usual()

    def old(query: Message) -> Message:
        if query.edns >= 0:
            reply = dns.message.make_response(query)
            reply.set_rcode(dns.rcode.FORMERR)
            return reply
        return answer_from(internet.zones[CLOUD[0]], query)

    internet.servers[CLOUD[0]] = old
    with internet:
        reply = Wire(internet.route, 0.0, 0.3).ask(CLOUD[0], NAME, A)
    assert reply.message
    assert reply.asked.answer == "1 records"


def test_a_silent_server_is_left_alone_after_a_while() -> None:
    internet = usual()
    internet.servers[CLOUD[0]] = is_silent
    with internet:
        wire = Wire(internet.route, 0.0, 0.05)
        said = [wire.ask(CLOUD[0], NAME, A).asked.answer for _ in range(GIVE_UP_AFTER + 1)]
    assert said == ["no answer"] * GIVE_UP_AFTER + [NOT_AGAIN]


def test_a_machine_without_ipv6_says_so() -> None:
    def route(*_: object) -> tuple[str, int]:
        raise OSError(errno.ENETUNREACH, "Network is unreachable")

    wire = Wire(route, 0.0)
    assert wire.ask("2a00:1450::1", NAME, A).asked.answer == NO_IPV6
    assert wire.ask("52.17.8.4", NAME, A).asked.answer == "not reached: Network is unreachable"


def test_one_server_is_not_asked_too_often() -> None:
    internet = usual()
    with internet:
        wire = Wire(internet.route, 0.05)
        start = time.monotonic()
        for _ in range(5):
            wire.ask(CLOUD[0], NAME, A)
    assert time.monotonic() - start >= 0.2


def test_stops_when_it_is_told_to() -> None:
    wire = Wire()
    wire.stopped.set()
    assert wire.ask("52.17.8.4", NAME, A).asked.answer == "stopped"


def test_a_circle_of_aliases_ends() -> None:
    internet = usual()
    internet.zone("azurewebsites.net.", CLOUD, "a CNAME b\nb CNAME a\n")
    with internet:
        resolver = Resolver(Wire(internet.route, 0.0))
        sight = resolver.look(dns.name.from_text("a.azurewebsites.net."), A)
    assert sight.state is State.UNKNOWN
    assert "circle" in sight.why


def test_name_servers_that_need_each_other_end() -> None:
    internet = usual()
    internet.zone("org.", ("192.5.6.30", "192.12.94.30"), "a NS ns.b\nb NS ns.a\n")
    with internet:
        resolver = Resolver(Wire(internet.route, 0.0))
        sight = resolver.look(dns.name.from_text("x.a.org."), A)
        assert len(internet.asked) < 100
    assert sight.state is State.UNKNOWN
    assert "have no address" in sight.why


def test_a_server_only_gives_addresses_of_its_own_names() -> None:
    message = dns.message.make_response(dns.message.make_query("x.org.", A))
    for name in ("ns.org.", "ns.com."):
        message.additional.append(dns.rrset.from_text(name, 60, "IN", "A", "52.1.1.1"))
    zone = dns.name.from_text("org.")
    assert glue(message, dns.name.from_text("ns.org."), zone) == ("52.1.1.1",)
    assert glue(message, dns.name.from_text("ns.com."), zone) == ()


def test_a_server_behind_an_alias_is_found() -> None:
    internet = usual()
    internet.zone("supplier.nl.", CLOUD, "ns CNAME ns1\n")
    with internet:
        resolver = Resolver(Wire(internet.route, 0.0))
        assert resolver.addresses(dns.name.from_text("ns.supplier.nl.")) == (CLOUD[0],)


def test_reads_the_resolvers_of_this_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(own_resolvers(), list)

    def none(*_: object) -> None:
        raise dns.resolver.NoResolverConfiguration

    monkeypatch.setattr("dns.resolver.Resolver", none)
    assert own_resolvers() == []
