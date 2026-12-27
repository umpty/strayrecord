"""Zones from accounts, read from a server on this machine that answers like the real ones."""

import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import dns.name
import pytest

from strayrecord.account import ROUTE53, base, signed
from strayrecord.cli import main
from strayrecord.command import AGENT, own_fetch
from strayrecord.model import Zone
from strayrecord.zonefile import ZoneError

WINKEL = dns.name.from_text("winkel.nl.")
EXPORT = """;; Domain: winkel.nl.
winkel.nl 3600 IN SOA a.ns.cloudflare.com. dns.cloudflare.com. 1 2 3 4 5
winkel.nl. 86400 IN NS a.ns.cloudflare.com.
www.winkel.nl. 1 IN CNAME gone.azurewebsites.net. ; cf_tags=cf-proxied:true
winkel.nl. 1 IN CNAME other.example.
winkel.nl. 1 IN MX 10 mail.winkel.nl.
"""
AWS = "https://route53.amazonaws.com/doc/2013-04-01/"
KEYS = {"AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "example/secret+value"}


@dataclass
class Provider:
    """Answers by path, and keeps what was asked."""

    answers: dict[str, tuple[int, str]] = field(default_factory=dict)
    asked: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)
    address: str = ""


@pytest.fixture
def provider() -> Iterator[Provider]:
    found = Provider()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # the library calls it like this
            found.asked.append((self.command, self.path, dict(self.headers.items())))
            path = urlsplit(self.path)
            marker = parse_qs(path.query).get("name", [""])[0]
            status, text = found.answers.get(
                f"{path.path}#{marker}", found.answers.get(path.path, (404, ""))
            )
            self.send_response(status)
            if status == 302:
                self.send_header("Location", text)
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *_: object) -> None:
            """The tests say what matters."""

    server = HTTPServer(("127.0.0.1", 0), Handler)
    found.address = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, args=(0.02,))
    thread.start()
    yield found
    server.shutdown()
    thread.join()
    server.server_close()


def cloudflare(provider: Provider, count: int = 3, export: str = EXPORT) -> Zone:
    from strayrecord.account import cloudflare as read  # noqa: PLC0415  # it has the same name

    provider.answers |= {
        "/zones": (200, json.dumps({"success": True, "result": [{"id": "z1"}]})),
        "/zones/z1/dns_records": (
            200,
            json.dumps({"success": True, "result_info": {"total_count": count}}),
        ),
        "/zones/z1/dns_records/export": (200, export),
    }
    environment = {"CLOUDFLARE_API_TOKEN": "tok3n", "CLOUDFLARE_BASE_URL": provider.address}
    return read(WINKEL, environment, own_fetch)


def test_reads_cloudflare(provider: Provider) -> None:
    zone = cloudflare(provider)
    assert [(one.kind, one.to) for one in zone.records][2:] == [
        ("CNAME", "gone.azurewebsites.net"),
        ("CNAME", "other.example"),
        ("MX", "10 mail.winkel.nl"),
    ]
    assert zone.notes == ()
    assert {method for method, *_ in provider.asked} == {"GET"}
    assert all(headers["Authorization"] == "Bearer tok3n" for *_, headers in provider.asked)
    assert all(headers["User-Agent"] == AGENT for *_, headers in provider.asked)


def test_an_export_that_is_too_short_is_named(provider: Provider) -> None:
    assert "some were not looked at" in cloudflare(provider, count=4).notes[0]


def test_a_key_that_sees_nothing(provider: Provider) -> None:
    provider.answers["/zones"] = (200, '{"success": true, "result": []}')
    environment = {"CLOUDFLARE_API_TOKEN": "tok3n", "CLOUDFLARE_BASE_URL": provider.address}
    from strayrecord.account import cloudflare as read  # noqa: PLC0415  # it has the same name

    with pytest.raises(ZoneError, match="sees no such zone"):
        read(WINKEL, environment, own_fetch)


def one_set(name: str, kind: str, inside: str) -> str:
    return f"<ResourceRecordSet><Name>{name}</Name><Type>{kind}</Type>{inside}</ResourceRecordSet>"


def values(*texts: str) -> str:
    inside = "".join(f"<ResourceRecord><Value>{text}</Value></ResourceRecord>" for text in texts)
    return f"<ResourceRecords>{inside}</ResourceRecords>"


def route53(provider: Provider, *zones: str) -> Zone:
    from strayrecord.account import route53 as read  # noqa: PLC0415  # it has the same name

    listed = "".join(zones) or hosted("Z1", "false")
    provider.answers["/2013-04-01/hostedzonesbyname"] = (
        200,
        f'<R xmlns="{AWS}"><HostedZones>{listed}</HostedZones></R>',
    )
    environment = {**KEYS, "AWS_ENDPOINT_URL_ROUTE_53": provider.address}
    return read(WINKEL, environment, own_fetch)


def hosted(identity: str, private: str, name: str = "winkel.nl.") -> str:
    return (
        f"<HostedZone><Id>/hostedzone/{identity}</Id><Name>{name}</Name>"
        f"<Config><PrivateZone>{private}</PrivateZone></Config></HostedZone>"
    )


def test_reads_route53_with_all_pages_and_aliases(provider: Provider) -> None:
    place = "/2013-04-01/hostedzone/Z1/rrset"
    alias = "<AliasTarget><DNSName>x.eu-west-1.elb.amazonaws.com.</DNSName></AliasTarget>"
    provider.answers |= {
        place: (
            200,
            f'<R xmlns="{AWS}">'
            + one_set("winkel.nl.", "SOA", values("ns.x. h.x. 1 2 3 4 5"))
            + one_set("winkel.nl.", "A", alias)
            + "<IsTruncated>true</IsTruncated><NextRecordName>\\052.winkel.nl.</NextRecordName>"
            "<NextRecordType>TXT</NextRecordType></R>",
        ),
        f"{place}#\\052.winkel.nl.": (
            200,
            f'<R xmlns="{AWS}">'
            + one_set("\\052.winkel.nl.", "TXT", values('"x\\303\\251"', '"v=spf1 -all"'))
            + "<IsTruncated>false</IsTruncated></R>",
        ),
    }
    listed = (hosted("Z0", "true"), hosted("Z1", "false"), hosted("Z2", "false", "xwinkel.nl."))
    zone = route53(provider, *listed)
    assert [(one.owner.to_text(), one.kind, one.to.split(" (")[0]) for one in zone.records] == [
        ("winkel.nl.", "SOA", "ns.x"),
        ("winkel.nl.", "ALIAS", "x.eu-west-1.elb.amazonaws.com"),
        ("*.winkel.nl.", "TXT", "text of 2 characters"),
        ("*.winkel.nl.", "TXT", "SPF"),
    ]
    assert {method for method, *_ in provider.asked} == {"GET"}


def test_a_record_that_cannot_be_read_stops_it(provider: Provider) -> None:
    provider.answers["/2013-04-01/hostedzone/Z1/rrset"] = (
        200,
        f'<R xmlns="{AWS}">{one_set("a.winkel.nl.", "A", values("1.2.3"))}</R>',
    )
    with pytest.raises(ZoneError, match=r"the A record of a\.winkel\.nl"):
        route53(provider)


def test_two_public_zones_are_not_mixed(provider: Provider) -> None:
    with pytest.raises(ZoneError, match="sees 2 public zones"):
        route53(provider, hosted("Z1", "false"), hosted("Z2", "false"))


def test_an_empty_answer_is_not_an_empty_zone(provider: Provider) -> None:
    provider.answers["/2013-04-01/hostedzone/Z1/rrset"] = (200, f'<R xmlns="{AWS}"></R>')
    with pytest.raises(ZoneError, match="gives none"):
        route53(provider)


def test_signs_as_the_library_of_aws_does() -> None:
    """The signature was made with botocore, for the same question and moment."""
    address = (
        f"{ROUTE53}/2013-04-01/hostedzone/Z1/rrset"
        "?maxitems=300&name=a%5C052.winkel.nl.&type=TXT&identifier=x%20y"
    )
    environment = {**KEYS, "AWS_SESSION_TOKEN": "session/example=="}
    headers = signed(address, environment, datetime(2026, 12, 28, 1, 2, 3, tzinfo=UTC))
    assert headers["Authorization"].endswith(
        "Signature=980a08a09fe72ee9f39248e0c4bc9547357a815956db1b96e88b1db701525913"
    )


def test_a_key_only_goes_over_an_encrypted_way() -> None:
    with pytest.raises(ZoneError, match="https"):
        base({"X": "http://elsewhere.example"}, "X", ROUTE53)
    assert base({"X": "http://127.0.0.1:1/"}, "X", ROUTE53) == "http://127.0.0.1:1"


def test_a_key_is_never_sent_on(provider: Provider) -> None:
    provider.answers["/x"] = (302, "https://elsewhere.example/")
    with pytest.raises(OSError, match="not followed"):
        own_fetch(f"{provider.address}/x", {"Authorization": "tok3n"})


@pytest.mark.parametrize(
    ("status", "text", "reason"),
    [
        (403, "", "status 403. The key may not read this"),
        (200, "{", "sends an answer that cannot be read"),
        (200, '{"success": false}', "refuses"),
        (200, '{"success": true, "result": [{}]}', "cannot be read"),
    ],
)
def test_an_account_that_fails_is_named(  # noqa: PLR0913, PLR0917  # fixtures and cases
    provider: Provider,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    status: int,
    text: str,
    reason: str,
) -> None:
    provider.answers["/zones"] = (status, text)
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "tok3n")
    monkeypatch.setenv("CLOUDFLARE_BASE_URL", provider.address)
    assert main(["check", "--from", "cloudflare", "winkel.nl"]) == 3
    printed = capsys.readouterr().err
    assert reason in printed
    assert "tok3n" not in printed


@pytest.mark.parametrize(
    ("given", "code", "reason"),
    [
        (["winkel.nl"], 3, "in the variable CLOUDFLARE_API_TOKEN"),
        (["a..nl"], 2, "not a name"),
        (["winkel.nl", "--origin", "winkel.nl"], 2, "is for files"),
    ],
)
def test_an_account_needs_a_key_and_a_name(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    given: list[str],
    code: int,
    reason: str,
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    assert main(["check", "--from", "cloudflare", *given]) == code
    assert reason in capsys.readouterr().err


def test_a_host_that_is_not_there_is_named() -> None:
    with pytest.raises(OSError, match=r"127\.0\.0\.1 cannot be reached"):
        own_fetch("http://127.0.0.1:1/", {})
