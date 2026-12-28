"""Records that are in use and look as if they were not. None of them may be called stray."""

import contextlib
import json
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from dns.message import Message
from tests.conftest import RANGES, Shop
from tests.internet import CLOUD, OWN, TOPS, WEB, Resolver, answer_from, is_silent
from tests.test_account import EXPORT

import strayrecord.judge
from strayrecord.cli import main
from strayrecord.command import Outside
from strayrecord.model import Judgement, Verdict
from strayrecord.page import LARGEST, Pages
from strayrecord.resolve import Resolver as Names
from strayrecord.resolve import State
from strayrecord.run import agreed
from strayrecord.wire import Wire

HEROKU = (
    b"HTTP/1.1 404 Not Found\r\n\r\n<html><body><iframe src="
    b'"//www.herokucdn.com/error-pages/no-such-app.html"></iframe></body></html>'
)
ALL_MINE = ["--mine", "52.29.0.0/16", "--mine-is-complete"]


def is_doubted(found: Mapping[str, Any]) -> bool:
    return (found["verdict"], found["settled"]) == ("not certain", False)


def kind_of(query: Message) -> str:
    return dns.rdatatype.to_text(query.question[0].rdtype)


def name_of(query: Message) -> str:
    return query.question[0].name.to_text()


class TestTheList:
    def test_a_name_that_only_exists_in_the_office(self, shop: Shop) -> None:
        found = shop.verdict("a CNAME host.int", "--mine", "*.int.winkel.nl")
        assert (found["verdict"], found["settled"]) == ("not certain", True)
        assert "in your list" in found["why"]

    def test_a_pattern_for_the_whole_zone_does_not_settle_it(self, shop: Shop) -> None:
        assert is_doubted(shop.verdict("a CNAME nowhere", "--mine", "*.winkel.nl"))

    @pytest.mark.parametrize("entry", ["a.winkel.nl", "*.a.winkel.nl", "db.a.winkel.nl"])
    @pytest.mark.parametrize("server", ["ns-1.awsdns-01.com.", "ns.lapsed.org."])
    def test_a_delegation_that_only_works_in_the_office(
        self, shop: Shop, entry: str, server: str
    ) -> None:
        found = shop.verdict(f"a NS {server}", "--mine", entry)
        assert is_doubted(found)
        assert "is in your list" in found["why"]

    def test_a_name_that_is_gone_at_a_service_still_needs_a_look(self, shop: Shop) -> None:
        found = shop.verdict("a CNAME gone.azurewebsites.net.", "--mine", "*.azurewebsites.net")
        assert is_doubted(found)


class TestBalancers:
    """Servers that refuse the zone and know names below it."""

    @pytest.fixture(autouse=True)
    def balancer(self, shop: Shop) -> None:
        def answers(query: Message) -> Message:
            reply = answer_from({}, query)
            if name_of(query) == "www.a.winkel.nl.":
                reply = dns.message.make_response(query)
                reply.flags |= dns.flags.AA
                if kind_of(query) == "A":
                    reply.answer.append(dns.rrset.from_text(name_of(query), 1, "IN", "A", WEB))
            return reply

        shop.internet.servers["205.251.196.1"] = answers
        shop.internet.zone("supplier.nl.", CLOUD, "lb A 205.251.196.1\nns-1 A 205.251.196.2\n")

    def test_a_name_of_the_zone_leads_through_it(self, shop: Shop) -> None:
        found = shop.verdicts("a NS lb.supplier.nl.\nshop CNAME www.a\n")
        assert found["a NS"]["verdict"] == "in use"

    def test_a_name_in_the_list_leads_through_it(self, shop: Shop) -> None:
        found = shop.verdict("a NS lb.supplier.nl.", "--mine", "www.a.winkel.nl")
        assert found["verdict"] == "in use"

    def test_without_a_name_to_ask_it_needs_a_look(self, shop: Shop) -> None:
        found = shop.verdict("a NS lb.supplier.nl.")
        assert is_doubted(found)
        assert "may still know names below it" in found["why"]

    def test_with_every_name_refused_it_is_stray(self, shop: Shop) -> None:
        found = shop.verdicts("a NS lb.supplier.nl.\nshop CNAME other.a\n")
        assert found["a NS"]["verdict"] == "stray"

    def test_with_many_names_not_every_one_is_asked(self, shop: Shop) -> None:
        records = "a NS lb.supplier.nl.\n" + "".join(f"s{one} CNAME n{one}.a\n" for one in range(9))
        assert "Not every name" in shop.verdicts(records)["a NS"]["why"]

    def test_a_host_of_whole_zones_needs_no_name(self, shop: Shop) -> None:
        assert shop.verdict("a NS ns-1.awsdns-01.com.")["verdict"] == "stray"

    def test_another_server_that_is_silent(self, shop: Shop) -> None:
        shop.internet.servers["205.251.196.2"] = is_silent
        records = "a NS ns-1.awsdns-01.com.\na NS ns-1.supplier.nl.\n"
        findings = json.loads(shop.check(records, "--json"))["findings"]
        found = [one for one in findings if one["name"] == "a"]
        assert len(found) == 2
        assert all(map(is_doubted, found))


def test_a_server_that_has_the_zone_and_forgets_to_say_so(shop: Shop) -> None:
    def modest(query: Message) -> Message:
        reply = dns.message.make_response(query)
        reply.answer.append(dns.rrset.from_text(name_of(query), 1, "IN", "SOA", "ns. h. 1 2 3 4 5"))
        return reply

    shop.internet.servers[CLOUD[0]] = lambda query: (
        modest(query)
        if name_of(query) == "a.winkel.nl." and kind_of(query) == "SOA"
        else answer_from(shop.internet.zones[CLOUD[0]], query)
    )
    assert is_doubted(shop.verdict("a NS ns-1.awsdns-01.com."))


class TestEveryServer:
    def test_a_server_whose_address_is_not_found(self, shop: Shop) -> None:
        shop.internet.zone(
            "org.", TOPS, f"two NS ns1.two\nns1.two A {CLOUD[0]}\ntwo NS ns.slow.com.\n"
        )
        shop.internet.zone("com.", TOPS, "slow NS ns.slow\nns.slow A 205.251.196.1\n")
        shop.internet.servers["205.251.196.1"] = is_silent
        shop.internet.zone("two.org.", (CLOUD[0],), "")
        found = shop.verdict("a CNAME live.two.org.")
        assert is_doubted(found)
        assert "1 of the 2 name servers" in found["why"]

    def test_a_server_that_only_has_ipv6(self, shop: Shop) -> None:
        shop.internet.zone(
            "org.",
            TOPS,
            f"two NS ns1.two\nns1.two A {CLOUD[0]}\ntwo NS ns2.two\nns2.two AAAA 2a00:1450::1\n",
        )
        shop.internet.zone("two.org.", (CLOUD[0],), "")
        assert is_doubted(shop.verdict("a CNAME live.two.org."))

    def test_the_last_of_many_servers(self, shop: Shop) -> None:
        many = "".join(f"many NS ns{one}.many\nns{one}.many A {CLOUD[0]}\n" for one in range(8))
        shop.internet.zone("org.", TOPS, f"{many}many NS zz.many\nzz.many A 205.251.196.1\n")
        shop.internet.servers["205.251.196.1"] = is_silent
        shop.internet.zone("many.org.", (CLOUD[0],), "")
        assert "8 of the 9" in shop.verdict("a CNAME live.many.org.")["why"]


def test_the_network_knows_the_first_name_of_a_chain(shop: Shop) -> None:
    shop.internet.zone("supplier.nl.", CLOUD, "app CNAME gone.azurewebsites.net.\n")
    shop.internet.servers[OWN] = Resolver(knows={"app.supplier.nl."})
    found = shop.verdict("a CNAME app.supplier.nl.")
    assert is_doubted(found)
    assert "app.supplier.nl leads to nothing on the internet" in found["why"]


def test_a_key_that_is_only_there_as_text(shop: Shop) -> None:
    def broken(query: Message) -> Message:
        reply = answer_from(shop.internet.zones[CLOUD[0]], query)
        if name_of(query).startswith("key.") and kind_of(query) == "TXT":
            reply.set_rcode(dns.rcode.NOERROR)
            reply.answer = [dns.rrset.from_text(name_of(query), 1, "IN", "TXT", '"p=MIIB"')]
        return reply

    for address in CLOUD:
        shop.internet.servers[address] = broken
    assert is_doubted(shop.verdict("s1._domainkey CNAME key.supplier.nl."))


@pytest.mark.parametrize(
    "record",
    [
        "abc CNAME gv-abc.dv.googlehosted.com.",
        "a CNAME gv-abc.domainverify.googlehosted.com.",
        "_0123 CNAME x.y.sectigo.com.",
        "_0123 CNAME x.comodoca.com.",
        "_0123456789abcdef CNAME x.supplier.nl.",
        "a CNAME 0123456789abcdef0123456789abcdef.supplier.nl.",
    ],
)
def test_a_proof_of_ownership_may_lead_nowhere(shop: Shop, record: str) -> None:
    for name in ("googlehosted.com.", "sectigo.com.", "comodoca.com."):
        shop.internet.zone(name, CLOUD, "")
    shop.internet.zone(
        "com.",
        TOPS,
        "".join(
            f"{name} NS ns1.{name}\nns1.{name} A {CLOUD[0]}\n{name} NS ns2.{name}\n"
            f"ns2.{name} A {CLOUD[1]}\n"
            for name in ("googlehosted", "sectigo", "comodoca")
        ),
    )
    found = shop.verdict(record)
    assert is_doubted(found)
    assert "proof" in found["why"] or "proves" in found["why"]


@pytest.mark.parametrize("owner", ["s1._domainkey", "_dmarc", "_sip._tcp"])
def test_a_name_with_work_to_do_is_no_proof_of_ownership(shop: Shop, owner: str) -> None:
    assert shop.verdict(f"{owner} CNAME x.supplier.nl.")["verdict"] == "stray"


@pytest.mark.parametrize("name", ["db.corp.local.", "x.internal.", "x.y.corp.", "nas.lan."])
def test_a_private_name_stays_here(shop: Shop, name: str) -> None:
    assert is_doubted(shop.verdict(f"a CNAME {name}"))
    assert not [one for one in shop.internet.asked if one[1] == name]


def test_an_end_that_the_internet_does_not_have(shop: Shop) -> None:
    found = shop.verdict("a CNAME www.notanend.")
    assert is_doubted(found)
    assert "used inside networks" in found["why"]


def test_without_an_own_resolver_no_name_is_gone(shop: Shop) -> None:
    with shop.internet as internet:
        resolver = Names(Wire(internet.route, 0.0, 0.3))
        sight = resolver.look(dns.name.from_text("www.lapsed.org."), dns.rdatatype.A)
    assert sight.state is State.UNKNOWN
    assert "--resolver" in sight.why


def test_a_private_name_in_the_list(shop: Shop) -> None:
    found = shop.verdict("a CNAME db.corp.local.", "--mine", "*.corp.local")
    assert (found["verdict"], found["settled"]) == ("not certain", True)


def test_one_list_of_a_provider_is_missing(shop: Shop) -> None:
    dates = {name: day for name, day in RANGES["dates"].items() if name != "Cloudflare"}  # type: ignore[attr-defined]  # it is a mapping
    file = shop.place / "cache" / "strayrecord" / "ranges.json"
    file.write_text(json.dumps(RANGES | {"dates": dates}), encoding="utf-8")
    found = shop.verdict("a A 91.198.174.192", *ALL_MINE)
    assert is_doubted(found)
    assert "without the list of Cloudflare" in found["why"]


def test_reports_to_a_missing_name_of_the_zone(shop: Shop) -> None:
    found = shop.verdict('_dmarc TXT "v=DMARC1; p=none; rua=mailto:x@gone.winkel.nl"')
    assert found["verdict"] == "stray"
    assert found["part"] == "reports to gone.winkel.nl"


def test_only_one_place_says_stray() -> None:
    place = Path(strayrecord.judge.__file__).parent
    texts = {file.name: file.read_text("utf-8") for file in place.glob("*.py")}
    makers = {name for name, text in texts.items() if "Verdict.STRAY" in text}
    assert makers == {"proof.py", "text.py"}
    assert "if lost:" in texts["text.py"]


class TestPages:
    def test_words_of_an_application_are_no_proof(self, shop: Shop) -> None:
        shop.internet.pages["a.winkel.nl"] = (
            b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n"
            b'{"error":"No such application route: /"}'
        )
        assert is_doubted(shop.verdict("a CNAME x.herokuapp.com.", "--http"))

    @pytest.mark.parametrize(
        ("name", "text"),
        [
            ("x.surge.sh.", b"<h1>project not found</h1>"),
            ("x.bitbucket.io.", b"<p>Repository not found</p>"),
            ("x.s3.amazonaws.com.", b"NoSuchBucket"),
        ],
    )
    def test_general_words_are_no_proof(self, shop: Shop, name: str, text: bytes) -> None:
        zone = ".".join(name.split(".")[-3:])
        top = zone.split(".", 1)[1]
        shop.internet.zone(
            ".", tuple(shop.internet.zones)[:13], f"{top} NS t.{top}\nt.{top} A {TOPS[0]}\n"
        )
        shop.internet.zone(top, (TOPS[0],), f"{zone} NS n.{zone}\nn.{zone} A {CLOUD[0]}\n")
        shop.internet.zone(zone, (CLOUD[0],), f"{name} A {WEB}\n")
        shop.internet.pages["a.winkel.nl"] = b"HTTP/1.1 404 No\r\n\r\n" + text
        found = shop.verdict(f"a CNAME {name}", "--http")
        assert shop.internet.requests
        assert is_doubted(found)

    def test_the_page_is_asked_again(self, shop: Shop) -> None:
        shop.internet.pages["a.winkel.nl"] = HEROKU
        assert shop.verdict("a CNAME x.herokuapp.com.", "--http")["verdict"] == "stray"
        assert len(shop.internet.requests) == 2

    def test_a_page_has_an_end(self, shop: Shop) -> None:
        start, page = HEROKU.split(b"\r\n\r\n")
        shop.internet.pages["a.winkel.nl"] = start + b"\r\n\r\n" + b"x" * 300_000 + page
        assert is_doubted(shop.verdict("a CNAME x.herokuapp.com.", "--http"))


@pytest.fixture
def tap() -> Iterator[int]:
    """A web server that sends a byte now and then, and never ends."""
    done = threading.Event()
    listener = socket.create_server(("127.0.0.1", 0))
    links = []

    def drip(link: socket.socket) -> None:
        while not done.wait(0.05):
            try:
                link.sendall(b"x")
            except OSError:
                return

    def accept() -> None:
        while True:
            try:
                link, _ = listener.accept()
            except OSError:
                return
            links.append(link)
            threading.Thread(target=drip, args=(link,), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    yield listener.getsockname()[1]
    done.set()
    listener.close()
    for link in links:
        link.close()


def pages_to(port: int, patience: float) -> Pages:
    return Pages("test", lambda *_: ("127.0.0.1", port), pause=0.0, patience=patience)


def test_a_page_that_never_ends_is_left(tap: int) -> None:
    start = time.monotonic()
    page = pages_to(tap, patience=0.5).get(dns.name.from_text("a.nl."), "x", (WEB,))
    assert (page.status, page.asked.answer) == (0, "no answer")
    assert time.monotonic() - start < 5


def test_a_flood_is_cut_off() -> None:
    listener = socket.create_server(("127.0.0.1", 0))

    def pour() -> None:
        link, _ = listener.accept()
        with link, contextlib.suppress(OSError):
            link.sendall(b"HTTP/1.1 404 Not Found\r\n\r\n")
            while True:
                link.sendall(b"x" * 65536)

    thread = threading.Thread(target=pour, daemon=True)
    thread.start()
    pages = pages_to(listener.getsockname()[1], patience=20.0)
    page = pages.get(dns.name.from_text("a.nl."), "x", (WEB,))
    thread.join()
    listener.close()
    assert page.status == 404
    assert len(page.text) <= LARGEST


def test_a_silent_service_is_left_alone_after_a_while(tap: int) -> None:
    pages = pages_to(tap, patience=0.3)
    said = [
        pages.get(dns.name.from_text(f"a{one}.nl."), "x", (WEB,)).asked.answer for one in range(5)
    ]
    assert said[:3] == ["no answer"] * 3
    assert all("not asked again" in one for one in said[3:])


def test_pages_do_not_wait_for_each_other(tap: int) -> None:
    pages = pages_to(tap, patience=1.0)
    start = time.monotonic()
    threads = [
        threading.Thread(
            target=pages.get, args=(dns.name.from_text(f"a{one}.nl."), str(one), (WEB,))
        )
        for one in range(12)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert time.monotonic() - start < 8


def test_a_stop_reaches_the_pages(tap: int) -> None:
    pages = pages_to(tap, patience=30.0)
    threading.Timer(0.3, pages.stopped.set).start()
    start = time.monotonic()
    pages.get(dns.name.from_text("a.nl."), "x", (WEB,))
    assert time.monotonic() - start < 10


def test_forged_and_damaged_answers_are_passed_by() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    name = dns.name.from_text("a.nl.")

    def play() -> None:
        raw, client = server.recvfrom(4096)
        query = dns.message.from_wire(raw)
        lie = dns.message.make_response(query)
        lie.set_rcode(dns.rcode.NXDOMAIN)
        stranger.sendto(lie.to_wire(), client)
        lie.id = query.id ^ 1
        server.sendto(lie.to_wire(), client)
        server.sendto(raw[:2] + b"\xff" * 9, client)
        truth = dns.message.make_response(query)
        truth.answer.append(dns.rrset.from_text(name, 1, "IN", "A", "1.2.3.4"))
        server.sendto(truth.to_wire(), client)

    thread = threading.Thread(target=play)
    thread.start()
    wire = Wire(lambda *_: ("127.0.0.1", server.getsockname()[1]), pause=0.0, patience=5.0)
    reply = wire.ask("52.1.1.1", name, dns.rdatatype.A)
    thread.join()
    server.close()
    stranger.close()
    assert reply.message
    assert reply.message.answer


def test_two_looks_have_to_see_the_same() -> None:
    first = Judgement(Verdict.STRAY, "one", part="include:a.nl")
    assert agreed(first, first).is_stray
    for second in (
        Judgement(Verdict.STRAY, "two", part="include:b.nl"),
        Judgement(Verdict.STRAY, "one", part="include:a.nl", claim="others"),
    ):
        found = agreed(first, second)
        assert (found.is_stray, found.settled) == (False, False)


def test_a_name_below_a_delegation_is_asked_there(shop: Shop) -> None:
    shop.internet.zone("sub.winkel.nl.", CLOUD, f"x A {WEB}\n")
    found = shop.verdicts(f"sub NS ns1.sub\nns1.sub A {CLOUD[0]}\na CNAME x.sub\n")
    assert "x.sub.winkel.nl exists" in found["a CNAME"]["why"]


def test_an_export_that_is_too_short_changes_the_exit_code(
    shop: Shop, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "tok3n")

    def codes(count: int) -> int:
        answers = {
            "zones": {"success": True, "result": [{"id": "z"}]},
            "dns_records": {"success": True, "result_info": {"total_count": count}},
        }

        def fetch(address: str, _: Mapping[str, str]) -> bytes:
            last = address.partition("?")[0].rpartition("/")[2]
            soa = EXPORT.split("winkel.nl. 86400")[0]
            return (soa if last == "export" else json.dumps(answers[last])).encode()

        with shop.internet as internet:
            outside = Outside(internet.route, fetch, 0.0, 0.3)
            given = ["check", "--from", "cloudflare", "winkel.nl", "--resolver", OWN]
            return main(given, outside)

    assert (codes(0), codes(1)) == (0, 3)


class TestAccepted:
    ENTRY = """[[accept]]
zone = "winkel.nl"
name = "{name}"
type = "{type}"
to = "{to}"
verdict = "{verdict}"
settled = {settled}
reason = "Looked at"
until = 2999-01-01
"""

    def entry(self, shop: Shop, found: Mapping[str, Any]) -> list[str]:
        text = self.ENTRY.format(**dict(found) | {"settled": str(found["settled"]).lower()})
        for key in ("part", "claim"):
            if found.get(key):
                text += f"{key} = {json.dumps(found[key])}\n"
        file = shop.place / "accept.toml"
        file.write_text(text, encoding="utf-8")
        return ["--accept", str(file)]

    def test_another_part_that_is_gone_is_new(self, shop: Shop) -> None:
        record = 'a TXT "v=spf1 include:lapsed.org include:_spf.supplier.nl -all"\n'
        shop.internet.zone("supplier.nl.", CLOUD, '_spf TXT "v=spf1 -all"\n')
        options = self.entry(shop, shop.verdicts(record)["a TXT"])
        shop.check(record, "--mine", "52.29.0.0/16", *options, code=0)
        shop.internet.zone("supplier.nl.", CLOUD, "")
        text = shop.check(record, "--mine", "52.29.0.0/16", *options, code=1)
        assert "now it is different" in text
        assert "_spf.supplier.nl" in text

    def test_a_name_that_others_can_take_since_then_is_new(self, shop: Shop) -> None:
        record = "a CNAME vm.cloudapp.net.\n"
        shop.internet.zone("net.", TOPS, f"cloudapp NS ns1.cloudapp\nns1.cloudapp A {CLOUD[0]}\n")
        shop.internet.zone("cloudapp.net.", (CLOUD[0],), f"vm A {WEB}\n")
        options = self.entry(shop, shop.verdicts(record)["a CNAME"])
        shop.check(record, "--mine", "52.29.0.0/16", *options, code=0)
        shop.internet.zone("cloudapp.net.", (CLOUD[0],), "")
        text = shop.check(record, "--mine", "52.29.0.0/16", *options, code=3)
        assert "others may be able to take this name" in text

    def test_what_needed_a_look_and_got_it_counts_no_more(self, shop: Shop) -> None:
        record = "b A 10.0.0.1\n"
        options = self.entry(shop, shop.verdicts(record, "--mine", "52.29.0.0/16")["b A"])
        shop.check(record, "--mine", "52.29.0.0/16", *options, code=0)


@pytest.mark.skipif(sys.platform == "win32", reason="there is no shell with a pipe")
def test_a_closed_pipe_keeps_the_exit_code(shop: Shop) -> None:
    """The real program with a zone that has a stray record and more text than fits in a pipe."""
    file = shop.place / "big.zone"
    lines = "".join(f"a{one} A 52.17.8.4\n" for one in range(3000))
    file.write_text(f"$ORIGIN winkel.nl.\n@ SOA n h 1 2 3 4 5\n{lines}", encoding="utf-8")
    code = (
        "import sys; from strayrecord.cli import main; from strayrecord.command import Outside\n"
        "def route(*_): raise OSError(65, 'no way')\n"
        "sys.exit(main(sys.argv[1:], Outside(route=route)))"
    )
    given = [sys.executable, "-c", code, "check", str(file), *ALL_MINE, "--resolver", OWN]
    process = subprocess.Popen(given, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.stdout
    assert process.stderr
    process.stdout.read(10)
    process.stdout.close()
    said = process.stderr.read()
    process.stderr.close()
    assert (process.wait(60), said) == (1, b"")
