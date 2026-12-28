"""What is said about each kind of record, with servers that say what real ones say."""

import json

import dns.flags
import dns.message
import dns.rcode
import pytest
from dns.message import Message
from tests.conftest import Shop
from tests.internet import CLOUD, OWN, OWNER, TOPS, WEB, Resolver, answer_from, fails, is_silent


@pytest.mark.parametrize(
    ("record", "proof"),
    [
        ("a CNAME gone.azurewebsites.net.", "gone.azurewebsites.net does not exist"),
        ("a CNAME www.lapsed.org.", "lapsed.org does not exist"),
        ("a CNAME chained.trafficmanager.net.", "leads to gone.azurewebsites.net"),
        ("a CNAME nowhere", "nowhere.winkel.nl does not exist"),
        ('a TXT "v=spf1 mx:b.winkel.nl -all"', "b.winkel.nl does not exist"),
        ('a TXT "v=spf1 include:b.winkel.nl -all"', "b.winkel.nl does not exist"),
        ("a DNAME lapsed.org.", "lapsed.org does not exist"),
        ("a PTR www.lapsed.org.", "lapsed.org does not exist"),
        ("a MX 10 mail.lapsed.org.", "lapsed.org does not exist"),
        ("a SRV 0 0 443 www.lapsed.org.", "lapsed.org does not exist"),
        ("a HTTPS 1 www.lapsed.org.", "lapsed.org does not exist"),
        ("a NS ns1.lapsed.org.", "lapsed.org does not exist"),
        ("a NS ns9", "not in the zone, and ns9.winkel.nl does not exist"),
        ("a NS ns-8.awsdns-01.com.", "does not know the zone a.winkel.nl"),
        ('a TXT "v=spf1 include:lapsed.org -all"', "only include:lapsed.org"),
        ('a TXT "v=spf1 " "redirect=_spf.lapsed.org"', "only redirect:_spf.lapsed.org"),
        ('a TXT "v=spf1 a:lapsed.org mx:lapsed.org -all"', "only mx:lapsed.org"),
        (
            'a TXT "v=spf1 include:_spf.supplier.nl -all"',
            "only include:_spf.supplier.nl > include:mail.lapsed.org",
        ),
        ('a TXT "v=DMARC1; p=none; rua=mailto:x@lapsed.org!10m"', "only reports to lapsed.org"),
        ('a TXT "v=TLSRPTv1; rua=https://t.lapsed.org/x"', "only reports to t.lapsed.org"),
        ("_acme-challenge CNAME a.lapsed.org.", "lapsed.org does not exist"),
    ],
)
def test_calls_a_record_stray_with_the_proof(shop: Shop, record: str, proof: str) -> None:
    found = shop.verdict(record)
    assert found["verdict"] == "stray"
    assert proof in found["why"]
    assert found["asked"]


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ("a CNAME db.corp.local.", "only exists inside networks"),
        ("a CNAME db.privatelink.azurewebsites.net.", "inside a network"),
        ("a CNAME gone.trafficmanager.net.", "switched off"),
        ("a CNAME _x.acm-validations.aws.", "decides when this name exists"),
        ("_acme-challenge CNAME x.supplier.nl.", "while a certificate is renewed"),
        ("a CNAME winkel.github.io.", "With --http it is asked"),
        ("a CNAME a", "in a circle"),
        ("a A 10.0.0.1", "not on the internet"),
        ("a A 52.17.8.4", "no list of your addresses"),
        ("a LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m", "are not judged"),
        ('a TXT "v=spf1 exists:%{i}.lapsed.org -all"', "macro"),
        ('a TXT "v=spf1 include:mail.google.com -all"', "no lists of senders"),
        ('a TXT "v=spf1 foo:bar -all"', "receivers do not know it"),
        ('a TXT "v=spf1 ip4:10.0.0.300 -all"', "not an address"),
        ('a TXT "v=spf1 include:a..b -all"', "not a name"),
        ('a TXT "v=DMARC1; rua=mailto:x@a..b"', "not a name"),
        ("a NS supplier.nl.", "without an address to ask"),
    ],
)
def test_wants_a_look_when_there_is_no_proof(shop: Shop, record: str, reason: str) -> None:
    found = shop.verdict(record)
    assert (found["verdict"], found["settled"]) == ("not certain", False)
    assert reason in found["why"]


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ("a CNAME now.azurewebsites.net.", "cannot be seen from outside"),
        ("a CNAME supplier.nl.", "without an address"),
        ("a A 192.0.2.1", "placeholder"),
        ("a A 172.64.1.1", "Cloudflare answers there for many"),
        ("a A 3.4.12.4", "runs a service of its own there"),
        ("a A 52.17.9.1", "AWS eu-west-1 answers there for many"),
        ('a TXT "google-site-verification=Zq9-secret"', "only Google knows"),
        ('a TXT "MS=ms12345678"', "only Microsoft knows"),
        ('a TXT "anything"', "purpose is not known"),
        ('a TXT "v=DKIM1; k=rsa; p="', "withdrawn"),
        ('a TXT "k=rsa; p=MIIB"', "signed with this key"),
        ('a TXT "v=spf1 include:_spf.google.com -all"', "every part of it exists"),
        ('a TXT "v=DMARC1; p=none; rua=mailto:x@google.com"', "every part of it exists"),
        ('a TXT "v=STSv1; id=1"', "MTA-STS"),
        ('a CAA 0 issue "ca.example"', "certificates"),
        ("a HTTPS 1 . alpn=h2", "its own name"),
        ('a TXT "v=spf1 mx:winkel.nl -all"', "every part of it exists"),
        ("a MX 10 @", "in the zone, without an address"),
    ],
)
def test_says_what_nobody_can_see(shop: Shop, record: str, reason: str) -> None:
    found = shop.verdict(record)
    assert (found["verdict"], found["settled"]) == ("not certain", True)
    assert reason in found["why"]


@pytest.mark.parametrize(
    ("record", "options"),
    [
        ("a A 52.17.8.4", ["--mine", "52.17.8.0/24"]),
        ("a CNAME now.azurewebsites.net.", ["--mine", "now.azurewebsites.net"]),
        ("a CNAME now.azurewebsites.net.", ["--mine", "*.azurewebsites.net"]),
        ("a CNAME ns1", ["--mine", "52.29.1.1"]),
        ("a MX 0 .", []),
        ('a TXT "v=spf1 -all"', []),
        ('a TXT "v=spf1 ip4:52.17.8.4 -all"', ["--mine", "52.17.8.4"]),
        ('a TXT "v=DMARC1; p=none; rua=mailto:x@winkel.nl"', []),
        ('a TXT "v=DMARC1; p=reject"', []),
    ],
)
def test_calls_a_record_in_use_with_the_proof(shop: Shop, record: str, options: list[str]) -> None:
    assert shop.verdict(record, *options)["verdict"] == "in use"


class TestNothingButProof:
    """A server that fails, lies, is slow or contradicts another one proves nothing."""

    RECORD = "a CNAME gone.azurewebsites.net."

    def not_certain(self, shop: Shop, *options: str) -> str:
        found = shop.verdict(self.RECORD, *options)
        assert (found["verdict"], found["settled"]) == ("not certain", False)
        why: str = found["why"]
        return why

    def test_silence(self, shop: Shop) -> None:
        for address in CLOUD:
            shop.internet.servers[address] = is_silent
        assert "no answer" in self.not_certain(shop)

    def test_failure(self, shop: Shop) -> None:
        for address in CLOUD:
            shop.internet.servers[address] = fails
        assert "SERVFAIL" in self.not_certain(shop)

    def test_refusal(self, shop: Shop) -> None:
        for address in CLOUD:
            shop.internet.servers[address] = lambda query: answer_from({}, query)
        assert "REFUSED" in self.not_certain(shop)

    def test_one_server_of_two(self, shop: Shop) -> None:
        shop.internet.servers[CLOUD[0]] = is_silent
        assert "1 of the 2 name servers" in self.not_certain(shop)

    def test_servers_that_do_not_agree(self, shop: Shop) -> None:
        def other(query: Message) -> Message:
            reply = answer_from(shop.internet.zones[CLOUD[0]], query)
            reply.set_rcode(dns.rcode.NOERROR)
            return reply

        shop.internet.servers[CLOUD[0]] = other
        assert shop.verdict(self.RECORD)["verdict"] == "not certain"

    def test_a_denial_by_somebody_else(self, shop: Shop) -> None:
        def cache(query: Message) -> Message:
            reply = answer_from(shop.internet.zones[CLOUD[0]], query)
            reply.flags &= ~dns.flags.AA
            return reply

        for address in CLOUD:
            shop.internet.servers[address] = cache
        assert "not as a server of the zone" in self.not_certain(shop)

    def test_a_denial_without_the_start_of_the_zone(self, shop: Shop) -> None:
        def bare(query: Message) -> Message:
            reply = answer_from(shop.internet.zones[CLOUD[0]], query)
            reply.authority.clear()
            return reply

        for address in CLOUD:
            shop.internet.servers[address] = bare
        self.not_certain(shop)

    def test_a_name_that_exists_for_another_type(self, shop: Shop) -> None:
        def broken(query: Message) -> Message:
            reply = answer_from(shop.internet.zones[CLOUD[0]], query)
            if dns.rdatatype.to_text(query.question[0].rdtype) == "AAAA":
                reply.set_rcode(dns.rcode.NOERROR)
            return reply

        for address in CLOUD:
            shop.internet.servers[address] = broken
        assert "do not agree" in self.not_certain(shop)

    def test_a_code_that_is_about_the_end_of_an_alias(self, shop: Shop) -> None:
        def eager(query: Message) -> Message:
            reply = answer_from(shop.internet.zones[CLOUD[0]], query)
            if reply.answer and "alias" in query.question[0].name.to_text():
                reply.set_rcode(dns.rcode.NXDOMAIN)
            return reply

        shop.internet.zone("supplier.nl.", CLOUD, "alias CNAME now.azurewebsites.net.\n")
        for address in CLOUD:
            shop.internet.servers[address] = eager
        assert shop.verdict("a CNAME alias.supplier.nl.")["verdict"] == "not certain"

    def test_a_name_that_comes_back(self, shop: Shop) -> None:
        seen = []

        def blinking(query: Message) -> Message:
            reply = answer_from(shop.internet.zones[CLOUD[0]], query)
            if "gone" in query.question[0].name.to_text():
                seen.append(query)
                if len(seen) > 7:
                    reply.set_rcode(dns.rcode.NOERROR)
            return reply

        for address in CLOUD:
            shop.internet.servers[address] = blinking
        assert "the second time not" in self.not_certain(shop)

    def test_a_name_that_the_network_knows(self, shop: Shop) -> None:
        shop.internet.servers[OWN] = Resolver(knows={"gone.azurewebsites.net."})
        assert "Your own resolver knows" in self.not_certain(shop)

    def test_a_network_that_says_nothing(self, shop: Shop) -> None:
        shop.internet.servers[OWN] = fails
        assert "gives no answer about" in self.not_certain(shop)

    def test_a_network_that_answers_for_everybody(self, shop: Shop) -> None:
        shop.internet.servers["192.0.2.53"] = fails
        assert "in place of the servers" in self.not_certain(shop)

    def test_no_way_out(self, shop: Shop) -> None:
        for address in list(shop.internet.zones):
            shop.internet.servers[address] = is_silent
        assert "no root server" in self.not_certain(shop)


def test_a_resolver_that_makes_up_names_is_not_believed(shop: Shop) -> None:
    shop.internet.servers[OWN] = Resolver(invents=True)
    text = shop.check("a CNAME gone.azurewebsites.net.\n", code=3)
    assert "--resolver" in text
    assert "says of every name that it exists" in text


def test_addresses_are_only_stray_next_to_a_complete_list(shop: Shop) -> None:
    records = "a A 52.17.8.4\nb A 91.198.174.192\nc A 172.64.0.1\nd AAAA 2a00:1450::1\n"
    mine = ["--mine", "52.29.0.0/16"]
    found = shop.verdicts(records, *mine)
    assert {found[name]["verdict"] for name in ("a A", "b A", "c A")} == {"not certain"}
    assert "not known whether your list is complete" in found["a A"]["why"]


def test_a_network_that_is_partly_yours(shop: Shop) -> None:
    options = ["--mine", "52.17.8.4", "--mine-is-complete"]
    found = shop.verdict('a TXT "v=spf1 ip4:52.17.8.0/24 -all"', *options)
    assert "only a part of it is in your list" in found["why"]


def test_a_name_in_the_list_that_is_not_on_the_internet(shop: Shop) -> None:
    found = shop.verdict("a CNAME gone.supplier.nl.", "--mine", "gone.supplier.nl")
    assert (found["verdict"], found["settled"]) == ("not certain", True)
    chain = shop.verdict("a CNAME chained.trafficmanager.net.", "--mine", "*.trafficmanager.net")
    assert (chain["verdict"], chain["settled"]) == ("not certain", False)


def test_addresses_outside_a_complete_list(shop: Shop) -> None:
    records = (
        "a A 52.17.8.4\nb A 91.198.174.192\nc A 172.64.0.1\nd AAAA 2a00:1450::1\n"
        'e TXT "v=spf1 ip4:52.17.8.0/28 ip4:52.29.3.3 ip4:300.1.1.1 -all"\nf A 10.0.0.1\n'
        "www CNAME a\n"
    )
    found = shop.verdicts(records, "--mine", "52.29.0.0/16", "--mine-is-complete")
    stray = {name for name, one in found.items() if one["verdict"] == "stray"}
    assert stray == {"a A", "b A", "d AAAA", "e TXT", "www CNAME"}
    assert found["a A"]["why"] == "not in your complete list, AWS eu-west-1 rents it out"
    assert found["e TXT"]["part"] == "ip4:52.17.8.0/28"


def test_without_the_ranges_no_address_is_stray(shop: Shop) -> None:
    (shop.place / "cache" / "strayrecord" / "ranges.json").unlink()
    options = ["--mine", "52.29.0.0/16", "--mine-is-complete"]
    text = shop.check("a A 52.17.8.4\n", *options, code=3)
    assert "'strayrecord ranges' was not run" in text


def test_your_own_server_may_only_answer_inside(shop: Shop) -> None:
    record = "a NS ns-8.awsdns-01.com."
    assert "own server" in shop.verdict(record, "--mine", CLOUD[0])["why"]


def test_a_server_below_its_own_zone_is_found_by_the_address_in_the_zone(shop: Shop) -> None:
    found = shop.verdicts(f"a NS ns.a\nns.a A {OWNER[0]}\n")
    assert "ns.a.winkel.nl does not know the zone a.winkel.nl" in found["a NS"]["why"]
    assert not found["a NS"]["settled"]


def test_a_list_of_senders_that_cannot_be_read_now(shop: Shop) -> None:
    for address in CLOUD:
        shop.internet.servers[address] = is_silent
    found = shop.verdict('a TXT "v=spf1 include:_spf.supplier.nl -all"')
    assert (found["verdict"], found["settled"]) == ("not certain", False)
    assert "no answer" in found["why"]


def test_a_record_outside_the_zone_is_named(shop: Shop) -> None:
    assert "lies outside the zone" in shop.verdict("a.other.nl. A 1.2.3.4")["why"]


def test_a_failing_server_is_not_stray(shop: Shop) -> None:
    shop.internet.servers["205.251.196.1"] = fails
    shop.internet.zone("awsdns-01.com.", CLOUD, "bad A 205.251.196.1\n")
    found = shop.verdict("a NS bad.awsdns-01.com.")
    assert (found["verdict"], found["settled"]) == ("not certain", False)
    assert "SERVFAIL" in found["why"]


def test_a_balancer_that_knows_no_zones_is_not_stray(shop: Shop) -> None:
    def balancer(query: Message) -> Message:
        reply = answer_from({}, query)
        if dns.rdatatype.to_text(query.question[0].rdtype) == "A":
            reply = dns.message.make_response(query)
            reply.flags |= dns.flags.AA
            reply.answer.append(dns.rrset.from_text(query.question[0].name, 1, "IN", "A", WEB))
        return reply

    shop.internet.servers["205.251.196.1"] = balancer
    shop.internet.zone("awsdns-01.com.", CLOUD, "ns A 205.251.196.1\n")
    found = shop.verdict("a NS ns.awsdns-01.com.")
    assert (found["verdict"], found["settled"]) == ("not certain", False)


def test_a_server_that_only_has_the_zone_above_is_stray(shop: Shop) -> None:
    shop.internet.zone("winkel.nl.", CLOUD, "")
    text = f"$ORIGIN winkel.nl.\n@ 60 SOA x h 1 2 3 4 5\n@ NS ns-8.awsdns-01.com.\nother A {WEB}\n"
    zone = dns.zone.from_text(text, origin="winkel.nl.", relativize=False)
    shop.internet.zones[CLOUD[0]][dns.name.from_text("winkel.nl.")] = zone
    found = shop.verdict("a NS ns-8.awsdns-01.com.")
    assert found["verdict"] == "stray"
    assert "NXDOMAIN" in found["why"]


def test_a_server_that_only_passes_answers_on(shop: Shop) -> None:
    def resolver(query: Message) -> Message:
        reply = answer_from(shop.internet.zones[OWNER[0]], query)
        reply.flags &= ~dns.flags.AA
        return reply

    shop.internet.servers["205.251.196.1"] = resolver
    shop.internet.zone("awsdns-01.com.", CLOUD, "ns A 205.251.196.1\n")
    found = shop.verdict("a NS ns.awsdns-01.com.")
    assert (found["verdict"], found["settled"]) == ("not certain", False)
    assert "not as a server of the zone" in found["why"]


def test_a_server_that_only_works_on_one_address(shop: Shop) -> None:
    shop.internet.zone("awsdns-01.com.", CLOUD, f"ns A {CLOUD[0]}\nns A {OWNER[0]}\n")
    findings = json.loads(shop.check("@ NS ns.awsdns-01.com.\n", "--json"))["findings"]
    found = next(one for one in findings if one["to"] == "ns.awsdns-01.com")
    assert (found["verdict"], found["settled"]) == ("not certain", False)
    assert "REFUSED" in found["why"]


def test_a_zone_that_only_the_own_resolver_finds(shop: Shop) -> None:
    def inside(query: Message) -> Message:
        reply = dns.message.make_response(query)
        if dns.rdatatype.to_text(query.question[0].rdtype) == "SOA":
            name = query.question[0].name
            reply.answer.append(dns.rrset.from_text(name, 1, "IN", "SOA", "a. b. 1 2 3 4 5"))
        else:
            reply.set_rcode(dns.rcode.NXDOMAIN)
        return reply

    shop.internet.servers[OWN] = inside
    assert "Your own resolver knows a.winkel.nl" in shop.verdict("a NS ns-8.awsdns-01.com.")["why"]


def test_a_network_that_answers_for_everybody_stops_every_question(shop: Shop) -> None:
    shop.internet.servers["192.0.2.53"] = fails
    records = 'a NS ns1.lapsed.org.\nb TXT "v=spf1 include:lapsed.org -all"\nc CNAME nowhere\n'
    found = shop.verdicts(records)
    assert all("in place of" in found[name]["why"] for name in ("a NS", "b TXT", "c CNAME"))


def test_a_zone_that_is_not_on_the_internet(shop: Shop) -> None:
    shop.internet.zones[TOPS[0]].pop(dns.name.from_text("nl."))
    shop.internet.zones[TOPS[1]].pop(dns.name.from_text("nl."))
    found = shop.verdict("a CNAME nowhere")
    assert "does not answer on the internet" in found["why"]


def test_a_file_that_is_behind(shop: Shop) -> None:
    def newer(query: Message) -> Message:
        reply = answer_from(shop.internet.zones[OWNER[0]], query)
        reply.set_rcode(dns.rcode.NOERROR)
        return reply

    for address in OWNER:
        shop.internet.servers[address] = newer
    assert "Is that up to date?" in shop.verdict("a CNAME nowhere")["why"]


def test_a_missing_dot_is_named(shop: Shop) -> None:
    found = shop.verdict("a CNAME now.azurewebsites.net")
    assert found["why"].endswith("Is there a dot missing after now.azurewebsites.net?")


def test_a_wildcard_in_the_zone_answers_for_its_names(shop: Shop) -> None:
    found = shop.verdicts("* A 52.17.8.4\na CNAME anything\n", "--mine", "52.17.8.4")
    assert found["a CNAME"]["verdict"] == "in use"


def test_every_name_of_a_wildcard_exists(shop: Shop) -> None:
    shop.internet.zone("supplier.nl.", CLOUD, f"* A {WEB}\n")
    assert "as every name beside it does" in shop.verdict("a CNAME x.supplier.nl.")["why"]


def test_a_part_of_a_name_can_be_stray(shop: Shop) -> None:
    records = "b A 52.17.8.4\nb A 172.64.0.1\na CNAME b\n"
    found = shop.verdicts(records, "--mine", "52.29.0.0/16", "--mine-is-complete")
    assert "only a part of b.winkel.nl is stray" in found["a CNAME"]["why"]


def test_an_answer_that_does_not_fit_in_a_datagram(shop: Shop) -> None:
    long = " ".join('"' + "x" * 200 + '"' for _ in range(10))
    shop.internet.zone(
        "supplier.nl.", CLOUD, f'_spf TXT {long}\n_spf TXT "v=spf1 include:lapsed.org -all"\n'
    )
    assert shop.verdict('a TXT "v=spf1 include:_spf.supplier.nl -all"')["verdict"] == "stray"


def test_a_chain_of_senders_ends(shop: Shop) -> None:
    text = "".join(
        f'n{one} TXT "v=spf1 include:n{one + 1}.supplier.nl -all"\n' for one in range(20)
    )
    shop.internet.zone(
        "supplier.nl.", CLOUD, text + '\nloop TXT "v=spf1 include:loop.supplier.nl"\n'
    )
    assert "stop after 10" in shop.verdict('a TXT "v=spf1 include:n0.supplier.nl -all"')["why"]


def test_a_circle_of_senders_ends(shop: Shop) -> None:
    shop.internet.zone("supplier.nl.", CLOUD, 'loop TXT "v=spf1 include:loop.supplier.nl"\n')
    assert "included before" in shop.verdict('a TXT "v=spf1 include:loop.supplier.nl"')["why"]


def test_senders_inside_the_zone(shop: Shop) -> None:
    records = (
        'a TXT "v=spf1 include:b.winkel.nl a:c.winkel.nl -all"\nb TXT "v=spf1 a:lapsed.org -all"\n'
    )
    found = shop.verdicts(records)
    assert found["a TXT"]["part"] == "include:b.winkel.nl > a:lapsed.org, a:c.winkel.nl"


def test_hostile_glue_leads_nowhere(shop: Shop) -> None:
    """A stranger cannot make this ask an address inside the network."""
    shop.internet.zone("org.", TOPS, "evil NS ns.evil\nns.evil A 127.0.0.1\nns.evil A 10.0.0.9\n")
    found = shop.verdict("a CNAME x.evil.org.")
    assert "not on the internet" in found["why"]
    assert {address for address, *_ in shop.internet.asked} <= {
        *shop.internet.zones,
        OWN,
    }


class TestPages:
    MISSING = (
        b"HTTP/1.1 404 Not Found\r\n\r\n"
        b"<p><strong>There isn't a GitHub Pages site here.</strong></p>"
    )

    def test_a_service_that_does_not_know_the_name(self, shop: Shop) -> None:
        shop.internet.pages["a.winkel.nl"] = self.MISSING
        found = shop.verdict("a CNAME winkel.github.io.", "--http")
        assert found["verdict"] == "stray"
        assert "There isn't a GitHub Pages site here." in found["why"]
        assert len(shop.internet.requests) == 2
        assert shop.internet.requests[0].startswith(b"GET / HTTP/1.1\r\nHost: a.winkel.nl\r\n")
        assert b"User-Agent: strayrecord/" in shop.internet.requests[0]

    def test_the_words_on_a_page_that_works_are_no_proof(self, shop: Shop) -> None:
        shop.internet.pages["a.winkel.nl"] = self.MISSING.replace(b"404 Not Found", b"200 OK")
        found = shop.verdict("a CNAME winkel.github.io.", "--http")
        assert (found["verdict"], found["settled"]) == ("not certain", True)

    @pytest.mark.parametrize("status", [b"403 No", b"404 No", b"429 Later", b"503 Later"])
    def test_another_failure_is_no_proof(self, shop: Shop, status: bytes) -> None:
        shop.internet.pages["a.winkel.nl"] = b"HTTP/1.1 " + status + b"\r\n\r\n"
        found = shop.verdict("a CNAME winkel.github.io.", "--http")
        assert (found["verdict"], found["settled"]) == ("not certain", False)

    @pytest.mark.parametrize("raw", [b"", b"nonsense\r\n\r\n", b"HTTP/1.1 abc\r\n\r\n"])
    def test_nonsense_is_no_proof(self, shop: Shop, raw: bytes) -> None:
        shop.internet.pages["a.winkel.nl"] = raw
        found = shop.verdict("a CNAME winkel.github.io.", "--http")
        assert not found["settled"]

    def test_a_page_in_pieces(self, shop: Shop) -> None:
        raw = (
            b"HTTP/1.1 404 No\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"1e\r\n<a href=//www.herokucdn.com/er\r\n"
            b"1b\r\nror-pages/no-such-app.html>\r\n0\r\n\r\n"
        )
        shop.internet.pages["a.winkel.nl"] = raw
        assert shop.verdict("a CNAME x.herokuapp.com.", "--http")["verdict"] == "stray"

    def test_a_redirect_is_not_followed(self, shop: Shop) -> None:
        raw = b"HTTP/1.1 301 Moved\r\nLocation: http://elsewhere.example/\r\n\r\n"
        shop.internet.pages["a.winkel.nl"] = raw
        assert "sends visitors on" in shop.verdict("a CNAME x.herokuapp.com.", "--http")["why"]
        assert len(shop.internet.requests) == 1

    def test_a_wildcard_is_not_asked(self, shop: Shop) -> None:
        assert "no page to ask for" in shop.verdict("* CNAME x.herokuapp.com.", "--http")["why"]

    def test_a_service_inside_the_network_is_not_asked(self, shop: Shop) -> None:
        shop.internet.zone("github.io.", CLOUD, "* A 127.0.0.1\n* A 10.0.0.1\n")
        found = shop.verdict("a CNAME winkel.github.io.", "--http")
        assert "it has no address on the internet" in found["why"]

    def test_only_known_services_are_asked(self, shop: Shop) -> None:
        shop.verdict("a CNAME now.azurewebsites.net.", "--http")
        assert shop.internet.requests == []

    def test_an_address_of_a_service(self, shop: Shop) -> None:
        found = shop.verdict("a A 185.199.108.153", "--http")
        assert "not reached" in found["why"]
        assert "GitHub Pages" in found["why"]


def test_no_secret_and_no_person_is_shown(shop: Shop) -> None:
    records = (
        '@ TXT "google-site-verification=Zq9Secret"\n@ TXT "plain Zq9Secret"\n'
        '_dmarc TXT "v=DMARC1; rua=mailto:Zq9Secret@lapsed.org"\n'
        '@ CAA 0 issue "ca.example; accounturi=https://ca.example/Zq9Secret"\n'
        '@ CAA 0 iodef "mailto:Zq9Secret@winkel.nl"\n'
        '@ HINFO "Zq9Secret" "x"\n@ TXT "v=spf1 Zq9Secret ip4:Zq9Secret foo:Zq9Secret -all"\n'
        '@ TXT "v=spf1 !!Zq9Secret! -all"\n'
        "@ RP Zq9Secret.winkel.nl. .\n"
    )
    for options in (["--all"], ["--json"]):
        assert "zq9secret" not in shop.check(records, *options).lower()


def test_the_report_names_what_a_program_needs(shop: Shop) -> None:
    text = shop.check(
        "a CNAME gone.azurewebsites.net.\n"
        "@ RRSIG A 13 2 60 20300101000000 20200101000000 1 winkel.nl. AAAA\n",
        "--json",
        code=1,
    )
    document = json.loads(text)
    assert document["format"] == 1
    assert document["summary"] | {"records": 6, "stray": 1, "open_strays": 1} == document["summary"]
    assert document["zones"][0]["made_by_signing"] == 1
    assert document["findings"][0]["claim"].startswith("others may be able to take this name")
