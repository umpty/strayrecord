"""What has to be there before a record is called stray, and what each missing part leads to."""

import json
from collections.abc import Callable
from typing import Any

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import pytest
from dns.message import Message
from dns.name import Name
from tests.conftest import Shop
from tests.internet import CLOUD, OWN, TOPS, WEB, answer_from, fails, is_silent
from tests.internet import Resolver as Own
from tests.test_doubt import ALL_MINE, HEROKU, is_doubted

from strayrecord.judge.proof import (
    IncompleteProof,
    NoSuchName,
    NoSuchPage,
    NoSuchZone,
    NotListed,
    Proof,
    hosts_whole_zones,
    judged,
)
from strayrecord.judge.way import Way, start
from strayrecord.judge.world import World
from strayrecord.mine import Mine
from strayrecord.resolve import Hearing, Resolver, Said
from strayrecord.wire import Wire
from strayrecord.zonefile import read_zone

OFFICE = "10.0.0.54"
SERVER = dns.name.from_text("ns-8.awsdns-01.com.")
OTHER = dns.name.from_text("ns-9.awsdns-01.com.")


def refuses(query: Message) -> Message:
    return answer_from({}, query)


class TestCompleteness:
    """A check that leaves something out is a fault, and never a silent absence of doubt."""

    def test_every_part_has_to_be_given(self) -> None:
        with pytest.raises(TypeError):
            Proof(why="gone")  # type: ignore[call-arg]  # that is what is tested

    def test_a_way_starts_with_the_record(self) -> None:
        zone = read_zone("$ORIGIN a.nl.\n@ SOA n h 1 2 3 4 5\nb CNAME c\n", "file")
        for steps in ((), start(zone, zone.records[0]).steps):
            with pytest.raises(ValueError, match="starts with the name"):
                Way(zone.records[1], steps)

    def test_an_address_without_an_answer(self) -> None:
        with pytest.raises(IncompleteProof, match="nothing is told"):
            NoSuchName((Hearing(SERVER, ("1.1.1.1", "1.1.1.2"), {"1.1.1.1": Said.NO}),))

    def test_no_server_at_all(self) -> None:
        with pytest.raises(IncompleteProof, match="no server"):
            NoSuchName(())

    def test_a_name_server_that_is_left_out(self) -> None:
        zone = read_zone(
            f"$ORIGIN a.nl.\n@ SOA n h 1 2 3 4 5\nb NS {SERVER}\nb NS {OTHER}\n", "file"
        )
        world = World(zone, Mine(), None, Resolver(Wire(lambda *_: ("127.0.0.1", 1), 0.0, 0.01)))
        heard = Hearing(SERVER, ("1.1.1.1",), {"1.1.1.1": Said.NO})
        proof = Proof(
            why="refused",
            way=start(zone, zone.records[1]),
            evidence=NoSuchZone(heard, ()),
            asked=(),
            claim=None,
            doubts=(),
        )
        with pytest.raises(IncompleteProof, match="nothing is told"):
            judged(world, proof)

    @pytest.mark.parametrize("evidence", [NoSuchPage("x"), NoSuchName])
    def test_an_obstacle_is_a_doubt(self, evidence: object) -> None:
        zone = read_zone("$ORIGIN a.nl.\n@ SOA n h 1 2 3 4 5\nb CNAME c.org.\n", "file")
        world = World(zone, Mine(), None, Resolver(Wire()), obstacle="a wall")
        heard = Hearing(SERVER, ("1.1.1.1",), {"1.1.1.1": Said.NO})
        proof = Proof(
            why="gone",
            way=start(zone, zone.records[1]),
            evidence=evidence if isinstance(evidence, NoSuchPage) else NoSuchName((heard,)),
            asked=(),
            claim=None,
            doubts=(),
        )
        assert judged(world, proof).why == "gone. a wall"

    def test_an_address_in_the_list_of_nobody(self) -> None:
        zone = read_zone("$ORIGIN a.nl.\n@ SOA n h 1 2 3 4 5\nb A 52.1.1.1\n", "file")
        world = World(zone, Mine(), None, Resolver(Wire()))
        doubts = NotListed().doubts(world, start(zone, zone.records[1]))
        assert "no list" in next(doubts)


class TestBalancers:
    @pytest.fixture(autouse=True)
    def balancer(self, shop: Shop) -> None:
        def answers(query: Message) -> Message:
            name = query.question[0].name
            if name.to_text() != "www.gslb.winkel.nl.":
                return refuses(query)
            reply = dns.message.make_response(query)
            reply.flags |= dns.flags.AA
            reply.answer.append(dns.rrset.from_text(name, 1, "IN", "A", WEB))
            return reply

        shop.internet.servers["205.251.196.1"] = answers
        shop.internet.zone("supplier.nl.", CLOUD, "lb A 205.251.196.1\n")

    def test_a_refused_name_proves_nothing(self, shop: Shop) -> None:
        found = shop.verdicts("gslb NS lb.supplier.nl.\nold CNAME old.gslb\n")
        assert is_doubted(found["gslb NS"])

    def test_a_name_that_only_a_list_of_senders_has(self, shop: Shop) -> None:
        found = shop.verdicts(
            "gslb NS lb.supplier.nl.\nold CNAME old.gslb\n"
            '@ TXT "v=spf1 a:www.gslb.winkel.nl -all"\n'
        )
        assert found["gslb NS"]["verdict"] == "in use"

    def test_a_name_that_only_another_zone_has(self, shop: Shop) -> None:
        other = shop.place / "bakker.nl"
        other.write_text("$ORIGIN bakker.nl.\n@ SOA n h 1 2 3 4 5\nwww CNAME www.gslb.winkel.nl.\n")
        found = shop.verdicts("gslb NS lb.supplier.nl.\nold CNAME old.gslb\n", str(other))
        assert found["gslb NS"]["verdict"] == "in use"


class TestTwoResolvers:
    """The office has its own names, and every resolver has to say no."""

    @pytest.mark.parametrize("order", [(OWN, OFFICE), (OFFICE, OWN)])
    def test_the_second_one_knows_the_name(self, shop: Shop, order: tuple[str, str]) -> None:
        shop.internet.servers[OFFICE] = Own(knows={"gone.supplier.nl."})
        given = [part for one in order for part in ("--resolver", one)]
        found = shop.verdict("a CNAME gone.supplier.nl.", *given)
        assert is_doubted(found)
        assert "knows gone.supplier.nl" in found["why"]

    @pytest.mark.parametrize(
        ("office", "reason"),
        [
            (is_silent, "gives no answer"),
            (refuses, "gives no answer"),
            (Own(invents=True), "makes up names"),
        ],
    )
    @pytest.mark.parametrize(
        "record", ["a CNAME gone.supplier.nl.", f"a NS {SERVER}", "a NS ns.lapsed.org."]
    )
    def test_the_second_one_is_no_help(
        self, shop: Shop, office: Callable[[Message], Message | None], reason: str, record: str
    ) -> None:
        shop.internet.servers[OFFICE] = office
        found = shop.verdict(record, "--resolver", OFFICE)
        assert is_doubted(found)
        assert reason in found["why"]


def test_a_lame_zone_makes_an_own_resolver_fail(shop: Shop) -> None:
    def recursive(query: Message) -> Message:
        name = query.question[0].name
        if name.is_subdomain(dns.name.from_text("a.winkel.nl.")):
            return fails(query)
        return Own()(query)

    shop.internet.servers[OWN] = recursive
    found = shop.verdict(f"a NS {SERVER}")
    assert found["verdict"] == "stray"
    assert "Your own resolver fails on it" in found["why"]


def test_an_own_resolver_that_fails_on_a_name_is_a_doubt(shop: Shop) -> None:
    shop.internet.servers[OWN] = fails
    assert is_doubted(shop.verdict("a CNAME gone.supplier.nl."))


class TestNamesOnTheWay:
    RECORDS = "a CNAME b\nb CNAME gone.azurewebsites.net.\n"

    @pytest.mark.parametrize("name", ["a", "b"])
    def test_a_name_inside_the_zone_is_in_the_list(self, shop: Shop, name: str) -> None:
        found = shop.verdicts(self.RECORDS, "--mine", f"{name}.winkel.nl")
        assert is_doubted(found["a CNAME"])
        assert is_doubted(found[f"{name} CNAME"])

    def test_the_own_resolver_knows_a_name_inside_the_zone(self, shop: Shop) -> None:
        shop.internet.servers[OWN] = Own(knows={"b.winkel.nl."})
        found = shop.verdicts(self.RECORDS)
        assert is_doubted(found["a CNAME"])
        assert is_doubted(found["b CNAME"])

    @pytest.mark.parametrize(
        ("target", "verdict"),
        [("gone.supplier.nl.", "stray"), ("intra.winkel.nl.", "not certain")],
    )
    def test_the_own_resolver_leads_the_same_alias_elsewhere(
        self, shop: Shop, target: str, verdict: str
    ) -> None:
        def office(query: Message) -> Message:
            name = query.question[0].name
            reply = Own()(query)
            if name.to_text() == "a.winkel.nl.":
                reply.answer.append(dns.rrset.from_text(name, 1, "IN", "CNAME", target))
            return reply

        shop.internet.servers[OWN] = office
        assert shop.verdict("a CNAME gone.supplier.nl.")["verdict"] == verdict

    def test_the_record_itself_is_in_the_list(self, shop: Shop) -> None:
        assert is_doubted(shop.verdict("vpn A 52.17.8.4", *ALL_MINE, "--mine", "vpn.winkel.nl"))

    def test_the_own_resolver_has_another_address(self, shop: Shop) -> None:
        shop.internet.servers[OWN] = Own(knows={"vpn.winkel.nl."})
        assert is_doubted(shop.verdict("vpn A 52.17.8.4", *ALL_MINE))

    @pytest.mark.parametrize("name", ["docs.winkel.nl.", "x.herokuapp.com."])
    def test_a_page_of_a_name_that_the_network_has(self, shop: Shop, name: str) -> None:
        shop.internet.pages["docs.winkel.nl"] = HEROKU
        assert shop.verdict("docs CNAME x.herokuapp.com.", "--http")["verdict"] == "stray"
        shop.internet.servers[OWN] = Own(knows={name})
        assert is_doubted(shop.verdict("docs CNAME x.herokuapp.com.", "--http"))

    def test_an_included_list_that_the_network_has(self, shop: Shop) -> None:
        shop.internet.servers[OWN] = Own(knows={"_spf.supplier.nl."})
        found = shop.verdict('a TXT "v=spf1 include:_spf.supplier.nl -all"')
        assert is_doubted(found)

    def test_the_apex_with_a_list_of_names_below_it(self, shop: Shop) -> None:
        records = "@ MX 10 mail.lapsed.org.\nwww A 52.29.0.1\n"
        found = shop.verdicts(records, "--mine", "www.winkel.nl")
        assert found["@ MX"]["verdict"] == "stray"


class TestARealResolver:
    """An own resolver that sees what everybody sees is no reason to doubt."""

    @pytest.fixture(autouse=True)
    def recursive(self, shop: Shop) -> None:
        def answers(query: Message) -> Message:
            reply = dns.message.make_response(query)
            name: Name = query.question[0].name
            kind = query.question[0].rdtype
            for _ in range(5):
                said = None
                for zones in shop.internet.zones.values():
                    asked = dns.message.make_query(name, kind)
                    one = answer_from(zones, asked)
                    if one.flags & dns.flags.AA and one.rcode() != dns.rcode.REFUSED:
                        said = one
                if said is None:
                    reply.set_rcode(dns.rcode.SERVFAIL)
                    return reply
                reply.answer += said.answer
                reply.set_rcode(said.rcode())
                alias = said.answer and said.answer[0].rdtype == dns.rdatatype.CNAME
                if not alias:
                    return reply
                name = said.answer[0][0].target
            return reply

        shop.internet.servers[OWN] = answers

    @pytest.mark.parametrize(
        "record",
        [
            "a CNAME gone.azurewebsites.net.",
            "a CNAME chained.trafficmanager.net.",
            "a CNAME nowhere",
            "vpn A 52.17.8.4",
            "@ MX 10 mail.lapsed.org.",
            '@ TXT "v=spf1 include:_spf.supplier.nl -all"',
            "_sip._tcp SRV 0 0 443 www.lapsed.org.",
            "*.w CNAME gone.supplier.nl.",
            f"a NS {SERVER}",
            "a NS ns1.lapsed.org.",
        ],
    )
    def test_the_same_view_leaves_it_stray(self, shop: Shop, record: str) -> None:
        assert shop.verdict(record, *ALL_MINE)["verdict"] == "stray"

    def test_a_page_stays_stray(self, shop: Shop) -> None:
        shop.internet.pages["a.winkel.nl"] = HEROKU
        assert shop.verdict("a CNAME x.herokuapp.com.", "--http")["verdict"] == "stray"


class TestExpiredDomains:
    @pytest.mark.parametrize("entry", ["www.lapsed.org", "*.lapsed.org"])
    def test_a_listed_name_needs_a_look(self, shop: Shop, entry: str) -> None:
        shop.check("old CNAME www.lapsed.org.\n", "--mine", entry, *ALL_MINE, code=3)
        found = shop.verdict("old CNAME www.lapsed.org.", "--mine", entry)
        assert is_doubted(found)

    def test_below_a_second_level_too(self, shop: Shop) -> None:
        shop.internet.zone(".", tuple(shop.internet.zones)[:13], f"uk NS t.uk\nt.uk A {TOPS[0]}\n")
        shop.internet.zone("co.uk.", (TOPS[0],), "")
        found = shop.verdict("old CNAME www.lapsed.co.uk.", "--mine", "www.lapsed.co.uk")
        assert is_doubted(found)


@pytest.mark.parametrize(
    ("server", "is_known"),
    [
        ("ns-8.awsdns-01.com", True),
        ("ns-421.awsdns-52.com", True),
        ("ns-576.awsdns-08.net", True),
        ("ns-1254.awsdns-28.org", True),
        ("ns-1942.awsdns-50.co.uk", True),
        ("ns-0.awsdns-00.com", False),
        ("ns-512.awsdns-00.net", False),
        ("ns-1024.awsdns-00.org", False),
        ("ns-1536.awsdns-00.co.uk", False),
        ("ns-1.awsdns-777.com", False),
        ("ns-421.awsdns-53.com", False),
        ("ns-421.awsdns-52.net", False),
        ("ns-2048.awsdns-64.com", False),
        ("ns1-01.azure-dns.com", True),
        ("ns1-01.azure-dns.nl", False),
        ("ns-cloud-a1.googledomains.com", True),
        ("ns-cloud-e4.googledomains.com", True),
        ("ns-cloud-f1.googledomains.com", False),
        ("ns-cloud-a5.googledomains.com", False),
        ("ada.ns.cloudflare.com", True),
        ("a.ada.ns.cloudflare.com", False),
        ("ada1.ns.cloudflare.com", False),
        ("blue.foundationdns.com", False),
        ("ada.ns.cloudflare.com.lapsed.org", False),
        ("ns3.digitalocean.com", True),
        ("ns4.digitalocean.com", False),
        ("ns.supplier.nl", False),
    ],
)
def test_knows_the_hosts_of_whole_zones(server: str, is_known: bool) -> None:
    assert hosts_whole_zones(server) is is_known


class TestEveryAddress:
    def test_the_second_address_of_a_name_server(self, shop: Shop) -> None:
        shop.internet.servers["205.251.196.1"] = is_silent
        shop.internet.zone("awsdns-01.com.", CLOUD, f"ns-8 A {CLOUD[0]}\nns-8 A 205.251.196.1\n")
        assert is_doubted(shop.verdict(f"a NS {SERVER}"))

    @pytest.mark.parametrize("second", [is_silent, fails])
    def test_the_second_address_of_a_server_of_the_target(
        self, shop: Shop, second: Callable[[Message], Message | None]
    ) -> None:
        shop.internet.servers["205.251.196.1"] = second
        text = f"two NS ns.two\nns.two A {CLOUD[0]}\nns.two A 205.251.196.1\n"
        shop.internet.zone("org.", TOPS, text)
        shop.internet.zone("two.org.", (CLOUD[0],), "")
        assert is_doubted(shop.verdict("a CNAME gone.two.org."))

    def test_more_addresses_than_are_asked(self, shop: Shop) -> None:
        many = "".join(f"ns.two A 40.90.5.{one}\n" for one in range(1, 9))
        shop.internet.zone("org.", TOPS, f"two NS ns.two\n{many}")
        shop.internet.zone("two.org.", tuple(f"40.90.5.{one}" for one in range(1, 9)), "")
        assert is_doubted(shop.verdict("a CNAME gone.two.org."))

    def test_more_servers_than_are_asked(self, shop: Shop) -> None:
        def delegation(count: int) -> str:
            return "".join(
                f"two NS ns{one}.two\nns{one}.two A {CLOUD[0]}\n" for one in range(count)
            )

        shop.internet.zone("two.org.", (CLOUD[0],), "")
        shop.internet.zone("org.", TOPS, delegation(20))
        assert shop.verdict("a CNAME gone.two.org.")["verdict"] == "stray"
        shop.internet.zone("org.", TOPS, delegation(21))
        found = shop.verdict("a CNAME gone.two.org.")
        assert is_doubted(found)
        assert "too many" in found["why"]


def test_an_accepted_failure_comes_back_when_the_name_is_gone(shop: Shop) -> None:
    record = "a CNAME gone.trafficmanager.net.\n"
    for address in CLOUD:
        shop.internet.servers[address] = fails
    found: dict[str, Any] = shop.verdicts(record)["a CNAME"]
    assert not found["seems_gone"]
    file = shop.place / "accept.toml"
    keys = ("zone", "name", "type", "to", "verdict", "settled")
    text = "".join(f"{key} = {json.dumps(found[key])}\n" for key in keys)
    file.write_text(f"[[accept]]\n{text}reason = 'x'\nuntil = 2999-01-01\n")
    options = ["--mine", "52.29.0.0/16", "--accept", str(file)]
    shop.check(record, *options, code=0)
    for address in CLOUD:
        shop.internet.servers[address] = lambda query: answer_from(
            shop.internet.zones[CLOUD[0]], query
        )
    assert "seems_gone = true" in shop.check(record, *options, code=3)
