"""Reads a zone from the account of its owner, with a key that only has to read."""

import hashlib
import hmac
import json
import re
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from urllib.parse import quote, urlencode, urlsplit
from xml.etree import ElementTree as ET

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from dns.name import Name

from strayrecord.model import ALIAS, Record, Zone, bare, zone_of
from strayrecord.ranges import Fetch
from strayrecord.zonefile import ZoneError, read_zone

CLOUDFLARE = "https://api.cloudflare.com/client/v4"
ROUTE53 = "https://route53.amazonaws.com"
AWS_XML = "{https://route53.amazonaws.com/doc/2013-04-01/}"
MOST_PAGES = 2000


def needed(environment: Mapping[str, str], name: str) -> str:
    value = environment.get(name, "").strip()
    if not value or not value.isascii() or not value.isprintable():
        raise ZoneError(f"it needs a key that can read the zone, in the variable {name}")
    return value


def base(environment: Mapping[str, str], name: str, usual: str) -> str:
    """Another address than the usual one, which gets the key: only encrypted or on this machine."""
    address = environment.get(name, "").rstrip("/") or usual
    parts = urlsplit(address)
    if parts.scheme != "https" and parts.hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ZoneError(f"{name} does not start with https://")
    return address


def cloudflare(name: Name, environment: Mapping[str, str], fetch: Fetch) -> Zone:
    """Uses the export of Cloudflare, and compares it with the number of records it has."""
    token = needed(environment, "CLOUDFLARE_API_TOKEN")
    start = base(environment, "CLOUDFLARE_BASE_URL", CLOUDFLARE)
    headers = {"Authorization": f"Bearer {token}"}

    def ask(path: str) -> dict[str, object]:
        answer = json.loads(fetch(f"{start}{path}", headers))
        if not isinstance(answer, dict) or not answer.get("success"):
            raise ZoneError("Cloudflare refuses the question")
        return answer

    zones = ask(f"/zones?{urlencode({'name': bare(name)})}").get("result")
    if not isinstance(zones, list) or len(zones) != 1:
        raise ZoneError("this key sees no such zone at Cloudflare")
    place = f"/zones/{quote(str(zones[0]['id']), safe='')}/dns_records"
    counted = ask(f"{place}?per_page=1").get("result_info")
    if not isinstance(counted, dict) or not isinstance(counted.get("total_count"), int):
        raise ZoneError("Cloudflare does not say how many records the zone has")
    text = fetch(f"{start}{place}/export", headers).decode("utf-8")
    zone = read_zone(text, "Cloudflare", name)
    own = sum(one.kind == "SOA" or (one.kind == "NS" and one.owner == name) for one in zone.records)
    if len(zone.records) + zone.left_out - own < counted["total_count"]:
        note = (
            f"Cloudflare has {counted['total_count']} records in {bare(name)} "
            f"and exports {len(zone.records) - own}, so some were not looked at"
        )
        return zone_of(name, zone.source, zone.records, [note])
    return zone


def signed(
    address: str, environment: Mapping[str, str], moment: datetime, region: str = "us-east-1"
) -> dict[str, str]:
    """The headers of a question to AWS, as Signature Version 4 describes them."""
    identity = needed(environment, "AWS_ACCESS_KEY_ID")
    secret = needed(environment, "AWS_SECRET_ACCESS_KEY")
    parts = urlsplit(address)
    time = moment.strftime("%Y%m%dT%H%M%SZ")
    headers = {"host": parts.netloc, "x-amz-date": time}
    if environment.get("AWS_SESSION_TOKEN"):
        headers["x-amz-security-token"] = needed(environment, "AWS_SESSION_TOKEN")
    names = ";".join(sorted(headers))
    lines = "".join(f"{key}:{headers[key]}\n" for key in sorted(headers))
    query = "&".join(sorted(parts.query.split("&")))
    nothing = hashlib.sha256(b"").hexdigest()
    request = f"GET\n{parts.path}\n{query}\n{lines}\n{names}\n{nothing}"
    scope = f"{time[:8]}/{region}/route53/aws4_request"
    digest = hashlib.sha256(request.encode()).hexdigest()
    text = f"AWS4-HMAC-SHA256\n{time}\n{scope}\n{digest}"
    key = f"AWS4{secret}".encode()
    for step in (*scope.split("/"), text):
        key = hmac.digest(key, step.encode(), "sha256")
    del headers["host"]
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={identity}/{scope}, "
        f"SignedHeaders={names}, Signature={key.hex()}"
    )
    return headers


def route53(name: Name, environment: Mapping[str, str], fetch: Fetch) -> Zone:
    """Reads the public zone of this name, with the aliases that only exist at AWS."""
    start = base(environment, "AWS_ENDPOINT_URL_ROUTE_53", ROUTE53)

    def ask(path: str, question: dict[str, str]) -> ET.Element:
        address = f"{start}/2013-04-01/{path}?{urlencode(question, quote_via=quote)}"
        return ET.fromstring(fetch(address, signed(address, environment, datetime.now(UTC))))  # noqa: S314  # expat limits entities, and it comes from AWS

    found = ask("hostedzonesbyname", {"dnsname": bare(name), "maxitems": "100"})
    here = [
        zone
        for zone in found.iter(f"{AWS_XML}HostedZone")
        if name_from(value(zone, "Name")) == name and value(zone, "Config/PrivateZone") != "true"
    ]
    if len(here) != 1:
        raise ZoneError(f"this key sees {len(here) or 'no'} public zones of that name at Route 53")
    path = f"hostedzone/{quote(value(here[0], 'Id').rpartition('/')[2], safe='')}/rrset"
    records = [
        record
        for page in pages(lambda question: ask(path, question))
        for one in page.iter(f"{AWS_XML}ResourceRecordSet")
        for record in records_of(one)
    ]
    counted = value(here[0], "ResourceRecordSetCount")
    if not records:
        raise ZoneError(f"Route 53 has {counted} records and gives none")
    return zone_of(name, "Route 53", records)


def pages(ask: Callable[[dict[str, str]], ET.Element]) -> Iterator[ET.Element]:
    question = {"maxitems": "300"}
    for _ in range(MOST_PAGES):
        page = ask(question)
        yield page
        if value(page, "IsTruncated") != "true":
            return
        following = {
            "name": value(page, "NextRecordName"),
            "type": value(page, "NextRecordType"),
            "identifier": value(page, "NextRecordIdentifier"),
        }
        question = {"maxitems": "300"} | {key: text for key, text in following.items() if text}
    raise ZoneError("Route 53 gives no end to the records")


def value(element: ET.Element, path: str) -> str:
    return element.findtext("/".join(f"{AWS_XML}{step}" for step in path.split("/")), "").strip()


def decimal(text: str) -> str:
    """Route 53 writes a sign as three octal digits, and everybody else as three decimal ones."""
    return re.sub(r"\\([0-3][0-7]{2})", lambda found: f"\\{int(found[1], 8):03}", text)


def name_from(text: str) -> Name:
    return dns.name.from_text(decimal(text)).canonicalize()


def records_of(element: ET.Element) -> Iterator[Record]:
    owner = name_from(value(element, "Name"))
    kind = value(element, "Type")
    if alias := value(element, "AliasTarget/DNSName"):
        yield Record(owner, ALIAS, name_from(alias))
    for one in element.iter(f"{AWS_XML}ResourceRecord"):
        try:
            data = dns.rdata.from_text(
                dns.rdataclass.IN,
                dns.rdatatype.from_text(kind),
                decimal(value(one, "Value")),
                dns.name.root,
                relativize=False,
            )
        except dns.exception.DNSException, ValueError:
            raise ZoneError(f"the {kind} record of {bare(owner)} cannot be read") from None
        yield Record.of(owner, data)


ACCOUNTS = {"cloudflare": cloudflare, "route53": route53}
