"""Which provider has an address, from the lists that the providers publish."""

import ipaddress
import json
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from strayrecord.clean import clean
from strayrecord.mine import Network
from strayrecord.store import write_private

VERSION = 1


class Use(StrEnum):
    """What a provider does with an address."""

    RENTED = "rented"
    SHARED = "shared"
    ITS_OWN = "its own"


type Entry = tuple[str, str, Use]
type Placed = tuple[tuple[str, str], list[str]]
type Fetch = Callable[[str, Mapping[str, str]], bytes]


class RangesError(Exception):
    """The lists cannot be used, with the reason for the user."""


@dataclass(frozen=True, slots=True)
class Holder:
    """The provider of an address, and what it does with it."""

    provider: str
    place: str
    use: Use

    def __str__(self) -> str:
        return f"{self.provider} {self.place}".strip()


def aws(raw: bytes) -> Iterator[Entry]:
    shared = {"CLOUDFRONT", "GLOBALACCELERATOR", "API_GATEWAY", "S3"}
    document = json.loads(raw)
    for kind, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
        for one in document[kind]:
            service = one["service"]
            use = Use.SHARED if service in shared else Use.ITS_OWN
            yield one[field], one["region"], Use.RENTED if service == "EC2" else use


def google(raw: bytes) -> Iterator[Entry]:
    for one in json.loads(raw)["prefixes"]:
        yield one.get("ipv4Prefix") or one["ipv6Prefix"], one["scope"], Use.RENTED


def oracle(raw: bytes) -> Iterator[Entry]:
    for region in json.loads(raw)["regions"]:
        for one in region["cidrs"]:
            use = Use.RENTED if one["tags"] == ["OCI"] else Use.ITS_OWN
            yield one["cidr"], region["region"], use


def geofeed(raw: bytes) -> Iterator[Entry]:
    for line in raw.decode("utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            network, country, _, city, *_ = [*line.split(","), "", "", "", ""]
            yield network.strip(), city.strip() or country.strip(), Use.RENTED


def vultr(raw: bytes) -> Iterator[Entry]:
    for one in json.loads(raw)["subnets"]:
        yield one["ip_prefix"], one["city"], Use.RENTED


def cloudflare(raw: bytes) -> Iterator[Entry]:
    found = json.loads(raw)["result"]
    yield from ((one, "", Use.SHARED) for one in found["ipv4_cidrs"] + found["ipv6_cidrs"])


def fastly(raw: bytes) -> Iterator[Entry]:
    found = json.loads(raw)
    yield from ((one, "", Use.SHARED) for one in found["addresses"] + found["ipv6_addresses"])


def github(raw: bytes) -> Iterator[Entry]:
    yield from ((one, "", Use.SHARED) for one in json.loads(raw)["pages"])


SOURCES: dict[str, tuple[str, Callable[[bytes], Iterator[Entry]]]] = {
    "AWS": ("https://ip-ranges.amazonaws.com/ip-ranges.json", aws),
    "Google Cloud": ("https://www.gstatic.com/ipranges/cloud.json", google),
    "Oracle Cloud": ("https://docs.oracle.com/iaas/tools/public_ip_ranges.json", oracle),
    "DigitalOcean": ("https://digitalocean.com/geo/google.csv", geofeed),
    "Linode": ("https://geoip.linode.com/", geofeed),
    "Vultr": ("https://geofeed.constant.com/?json", vultr),
    "Cloudflare": ("https://api.cloudflare.com/client/v4/ips", cloudflare),
    "Fastly": ("https://api.fastly.com/public-ip-list", fastly),
    "GitHub Pages": ("https://api.github.com/meta", github),
}


@dataclass(frozen=True, slots=True)
class Ranges:
    """The lists of all providers, by the length of the network and then its number."""

    dates: dict[str, str]
    networks: dict[str, dict[str, list[list[str]]]]

    @property
    def oldest(self) -> str:
        return min(self.dates.values())

    @property
    def missing(self) -> list[str]:
        return sorted(SOURCES.keys() - self.dates.keys())

    def holder(self, network: Network) -> Holder | None:
        """Who has the whole network. A shared use of any part of it goes before a rented one."""
        number, bits = int(network.network_address), network.max_prefixlen
        found = [
            Holder(provider, place, Use(use))
            for length in range(network.prefixlen, -1, -1)
            for provider, place, use in self.networks.get(f"{network.version}/{length}", {}).get(
                str(number >> (bits - length)), ()
            )
        ]
        for use in (Use.SHARED, Use.RENTED, Use.ITS_OWN):
            for one in found:
                if one.use is use:
                    return one
        return None


def key(text: str) -> tuple[str, str]:
    network = ipaddress.ip_network(text)
    number = int(network.network_address) >> (network.max_prefixlen - network.prefixlen)
    return f"{network.version}/{network.prefixlen}", str(number)


def entries_of(provider: str, fetch: Fetch) -> list[Placed]:
    address, read = SOURCES[provider]
    entries = [
        (key(network), [provider, clean(place), use.value])
        for network, place, use in read(fetch(address, {}))
    ]
    if not entries:
        raise ValueError("it is empty")
    return entries


def collect(fetch: Fetch, known: Ranges | None) -> tuple[Ranges, dict[str, str]]:
    """Gets every list. What cannot be had stays as it was, and is named with the reason."""
    dates: dict[str, str] = {}
    networks: dict[str, dict[str, list[list[str]]]] = {}
    failures: dict[str, str] = {}
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    for provider in SOURCES:
        try:
            entries = entries_of(provider, fetch)
            dates[provider] = today
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            failures[provider] = clean(str(error)) or type(error).__name__
            entries = kept(known, provider)
            if known and provider in known.dates:
                dates[provider] = known.dates[provider]
        for (length, number), entry in entries:
            networks.setdefault(length, {}).setdefault(number, []).append(entry)
    return Ranges(dates, networks), failures


def kept(known: Ranges | None, provider: str) -> list[Placed]:
    if known is None:
        return []
    return [
        ((length, number), entry)
        for length, numbers in known.networks.items()
        for number, entries in numbers.items()
        for entry in entries
        if entry[0] == provider
    ]


def save(ranges: Ranges, file: Path) -> None:
    document = {"version": VERSION, "dates": ranges.dates, "networks": ranges.networks}
    file.parent.mkdir(parents=True, exist_ok=True)
    write_private(file, json.dumps(document, separators=(",", ":")))


def load(file: Path) -> Ranges | None:
    """The lists that were kept, or nothing when there are none yet."""
    try:
        document: Any = json.loads(file.read_text("utf-8"))
    except FileNotFoundError:
        return None
    except ValueError:
        raise RangesError(f"{file} is damaged. 'strayrecord ranges' writes it again") from None
    if not isinstance(document, dict) or document.get("version") != VERSION:
        raise RangesError(f"{file} is of another version. 'strayrecord ranges' writes it again")
    dates, networks = document.get("dates"), document.get("networks")
    if not (dates and isinstance(dates, dict) and isinstance(networks, dict)):
        raise RangesError(f"{file} is damaged. 'strayrecord ranges' writes it again")
    return Ranges(dates, networks)
