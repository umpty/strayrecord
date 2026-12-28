"""Writes the zones and settings of an internet that lives in one container without a network.

The addresses are the real ones of the root servers and made up ones for the rest, so the program
runs as it is installed, without a setting for tests.
"""

import json
import sys
from pathlib import Path

from strayrecord.ranges import SOURCES
from strayrecord.resolve import ROOT_SERVERS

TOPS = ("192.5.6.30", "192.12.94.30")
CLOUD = ("40.90.4.1", "64.4.48.1")
OWNER = ("52.29.1.1", "52.29.2.2")
REFUSES = "205.251.192.1"
FAILS = "205.251.196.1"
SILENT = "205.251.198.1"
BALANCER = "205.251.200.1"
WEB = "20.50.1.1"
MANY = 900
SHOP = """@ A 52.29.1.10
www CNAME @
now CNAME shop-now.azurewebsites.net.
shop CNAME shop-old.azurewebsites.net.
chain CNAME chained.trafficmanager.net.
docs CNAME winkel.github.io.
app CNAME winkel.herokuapp.com.
gone CNAME www.lapsed.org.
slow CNAME x.silent.net.
broken CNAME x.fails.net.
gslb NS lb1.supplier.nl.
geo CNAME www.gslb
intra CNAME host.int
inside CNAME db.office.supplier.nl.
local CNAME db.corp.local.
vpn A 52.17.8.4
cdn A 172.64.0.1
@ MX 10 aspmx.l.google.com.
@ MX 20 mail.lapsed.org.
@ TXT "v=spf1 include:_spf.google.com include:_spf.supplier.nl include:mail.lapsed.org -all"
@ TXT "google-site-verification=made-up"
_dmarc TXT "v=DMARC1; p=none; rua=mailto:jan@lapsed.org"
lame NS ns-8.awsdns-01.com.
nsgone NS ns1.lapsed.org.
failing NS ns-fails.awsdns-01.com.
quiet NS ns-silent.awsdns-01.com.
"""
EXPECTED = {
    "stray": [
        "lame NS",
        "nsgone NS",
        "shop CNAME",
        "chain CNAME",
        "docs CNAME",
        "app CNAME",
        "gone CNAME",
        "vpn A",
        "@ MX 20 mail.lapsed.org",
        "@ TXT SPF",
        "_dmarc TXT",
    ],
    "in use": ["@ SOA", "@ NS", "ns1 A", "ns2 A", "@ A", "www CNAME", "gslb NS"],
    "not certain, needs a look": [
        "slow CNAME",
        "broken CNAME",
        "inside CNAME",
        "local CNAME",
        "failing NS",
        "quiet NS",
    ],
    "not certain": [
        "now CNAME",
        "geo CNAME",
        "intra CNAME",
        "cdn A",
        "@ MX 10 aspmx.l.google.com",
        "@ TXT text for Google",
    ],
}


def start(name: str, servers: tuple[str, ...]) -> str:
    text = f"$ORIGIN {name}\n$TTL 3600\n@ SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
    return text + "".join(
        f"@ NS ns{number}\nns{number} A {address}\n" for number, address in enumerate(servers, 1)
    )


def given_to(name: str, servers: tuple[str, ...]) -> str:
    return "".join(
        f"{name} NS ns{number}.{name}\nns{number}.{name} A {address}\n"
        for number, address in enumerate(servers, 1)
    )


def names_to(top: str, names: dict[str, tuple[str, ...]]) -> str:
    return start(top, TOPS) + "".join(given_to(one, servers) for one, servers in names.items())


def world() -> dict[str, tuple[tuple[str, ...], dict[str, str | None]]]:
    """The name servers: their addresses, and their zones with what is in them."""
    roots = tuple(ROOT_SERVERS.values())
    root = "$ORIGIN .\n$TTL 3600\n@ SOA a.root-servers.net. h. 1 1800 900 604800 86400\n"
    for letter, address in ROOT_SERVERS.items():
        root += f"@ NS {letter}.root-servers.net.\n{letter}.root-servers.net. A {address}\n"
    root += "".join(given_to(f"{top}.", TOPS) for top in ("com", "net", "nl", "io", "org"))
    cloud = {
        "azurewebsites.net.": f"shop-now A {WEB}\n"
        + "".join(f"n{number} A {WEB}\n" for number in range(MANY)),
        "trafficmanager.net.": "chained CNAME gone-app.azurewebsites.net.\n",
        "github.io.": f"* A {WEB}\n",
        "herokuapp.com.": f"* A {WEB}\n",
        "google.com.": f'aspmx.l A {WEB}\n_spf TXT "v=spf1 ip4:20.50.0.0/16 -all"\n',
        "awsdns-01.com.": f"ns-8 A {REFUSES}\nns-fails A {FAILS}\nns-silent A {SILENT}\n",
        "supplier.nl.": f'_spf TXT "v=spf1 include:mail.lapsed.org -all"\nlb1 A {BALANCER}\n',
    }
    return {
        "root": (roots, {".": root}),
        "tops": (
            TOPS,
            {
                "net.": names_to(
                    "net.",
                    {
                        "azurewebsites": CLOUD,
                        "trafficmanager": CLOUD,
                        "fails": (FAILS,),
                        "silent": (SILENT,),
                    },
                ),
                "nl.": names_to("nl.", {"winkel": OWNER, "supplier": CLOUD}),
                "com.": names_to(
                    "com.", dict.fromkeys(("herokuapp", "awsdns-01", "google"), CLOUD)
                ),
                "io.": names_to("io.", {"github": CLOUD}),
                "org.": names_to("org.", {}),
            },
        ),
        "cloud": (CLOUD, {name: start(name, CLOUD) + text for name, text in cloud.items()}),
        "owner": (OWNER, {"winkel.nl.": start("winkel.nl.", OWNER) + SHOP}),
        "refuses": ((REFUSES,), {}),
        "balancer": (
            (BALANCER,),
            {"www.gslb.winkel.nl.": start("www.gslb.winkel.nl.", (BALANCER,)) + f"@ A {WEB}\n"},
        ),
        "fails": ((FAILS,), {"fails.net.": None, "failing.winkel.nl.": None}),
    }


def write(place: Path) -> None:
    (place / "zones").mkdir(parents=True)
    addresses = [SILENT, WEB]
    for group, (own, zones) in world().items():
        addresses += own
        settings = (
            f'server:\n username: ""\n zonesdir: "{place}/zones"\n pidfile: "{place}/{group}.pid"\n'
            f' xfrdfile: ""\n zonelistfile: "{place}/{group}.list"\n server-count: 1\n'
            " rrl-ratelimit: 0\n"
        )
        settings += "".join(f" ip-address: {address}\n" for address in own)
        settings += "remote-control:\n control-enable: no\n"
        for name, text in zones.items():
            file = f"{group}-{name}zone"
            if text is not None:
                (place / "zones" / file).write_text(text)
            settings += f'zone:\n name: "{name}"\n zonefile: "{file}"\n'
        (place / f"{group}.conf").write_text(settings)
    (place / "addresses").write_text("\n".join(addresses) + "\n")
    (place / "winkel.nl.zone").write_text(start("winkel.nl.", OWNER) + SHOP)
    ranges = {
        "version": 1,
        "dates": dict.fromkeys(SOURCES, "2999-01-01"),
        "networks": {
            "4/16": {str((52 << 8) + 17): [["AWS", "eu-west-1", "rented"]]},
            "4/13": {str((172 << 5) + 8): [["Cloudflare", "", "shared"]]},
        },
    }
    (place / "ranges.json").write_text(json.dumps(ranges))


def compare(report: Path) -> int:
    """Whether the report says about every record what is true in this world."""
    said: dict[str, list[str]] = {key: [] for key in EXPECTED}
    for one in json.loads(report.read_text())["findings"]:
        look = "" if one["settled"] else ", needs a look"
        said[one["verdict"] + look].append(f"{one['name']} {one['type']} {one['to']}")
    wrong = 0
    for verdict, wanted in EXPECTED.items():
        left = [one for one in said[verdict] if not one.startswith(tuple(wanted))]
        lost = [one for one in wanted if not any(it.startswith(one) for it in said[verdict])]
        wrong += len(left) + len(lost)
        sys.stdout.write(f"{verdict}: {len(said[verdict])}, wrong: {left}, missing: {lost}\n")
    return min(wrong, 1)


if __name__ == "__main__":
    if sys.argv[1] == "write":
        write(Path(sys.argv[2]))
    else:
        sys.exit(compare(Path(sys.argv[2])))
