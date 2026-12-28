"""The list of the user, the lists of providers and the list of accepted findings."""

import ipaddress
import json
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

import dns.name
import pytest
from tests.conftest import Shop

from strayrecord.mine import ListError, entries_in, read_list
from strayrecord.ranges import RangesError, Use, collect, load, save
from strayrecord.services import service_of, services
from strayrecord.wire import is_public

LISTS = {
    "ip-ranges.amazonaws.com": {
        "prefixes": [
            {"ip_prefix": "52.16.0.0/15", "region": "eu-west-1", "service": "AMAZON"},
            {"ip_prefix": "52.16.0.0/15", "region": "eu-west-1", "service": "EC2"},
            {"ip_prefix": "52.17.9.0/24", "region": "GLOBAL", "service": "CLOUDFRONT"},
            {"ip_prefix": "3.4.12.4/32", "region": "eu-west-1", "service": "AMAZON"},
        ],
        "ipv6_prefixes": [
            {"ipv6_prefix": "2600:1f18::/33", "region": "us-east-1", "service": "EC2"}
        ],
    },
    "www.gstatic.com": {
        "prefixes": [
            {"ipv4Prefix": "34.35.0.0/16", "scope": "africa-south1"},
            {"ipv6Prefix": "2600:1900:8000::/44", "scope": "africa-south1"},
        ]
    },
    "docs.oracle.com": {
        "regions": [
            {
                "region": "eu-zurich-1",
                "cidrs": [
                    {"cidr": "140.238.0.0/16", "tags": ["OCI"]},
                    {"cidr": "134.70.0.0/17", "tags": ["OSN", "OBJECT_STORAGE"]},
                ],
            }
        ]
    },
    "digitalocean.com": "5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n",
    "geoip.linode.com": "# a remark\n\n45.33.0.0/17,US,,,\n",
    "geofeed.constant.com": {"subnets": [{"ip_prefix": "45.32.0.0/21", "city": "Piscataway"}]},
    "api.cloudflare.com": {"result": {"ipv4_cidrs": ["172.64.0.0/13"], "ipv6_cidrs": []}},
    "api.fastly.com": {"addresses": ["151.101.0.0/16"], "ipv6_addresses": ["2a04:4e40::/32"]},
    "api.github.com": {"pages": ["185.199.108.153/32"]},
}


def fetch(address: str, headers: Mapping[str, str]) -> bytes:
    assert not headers
    found = LISTS[address.split("/")[2]]
    return (found if isinstance(found, str) else json.dumps(found)).encode()


@pytest.mark.parametrize(
    ("address", "holder", "use"),
    [
        ("52.17.8.4", "AWS eu-west-1", Use.RENTED),
        ("52.17.9.4", "AWS GLOBAL", Use.SHARED),
        ("3.4.12.4", "AWS eu-west-1", Use.ITS_OWN),
        ("2600:1f18::1", "AWS us-east-1", Use.RENTED),
        ("34.35.1.1", "Google Cloud africa-south1", Use.RENTED),
        ("140.238.1.1", "Oracle Cloud eu-zurich-1", Use.RENTED),
        ("134.70.1.1", "Oracle Cloud eu-zurich-1", Use.ITS_OWN),
        ("5.101.96.1", "DigitalOcean Amsterdam", Use.RENTED),
        ("45.33.1.1", "Linode US", Use.RENTED),
        ("45.32.1.1", "Vultr Piscataway", Use.RENTED),
        ("172.67.1.1", "Cloudflare", Use.SHARED),
        ("151.101.1.1", "Fastly", Use.SHARED),
        ("185.199.108.153", "GitHub Pages", Use.SHARED),
        ("91.198.174.192", None, None),
    ],
)
def test_knows_who_has_an_address(
    tmp_path: Path, address: str, holder: str | None, use: Use | None
) -> None:
    ranges, failures = collect(fetch, None)
    assert not failures
    save(ranges, tmp_path / "new" / "ranges.json")
    kept = load(tmp_path / "new" / "ranges.json")
    assert kept
    found = kept.holder(ipaddress.ip_network(address))
    assert (str(found) if found else None, found.use if found else None) == (holder, use)


def test_a_list_that_cannot_be_had_stays_as_it_was() -> None:
    known, _ = collect(fetch, None)
    known.dates["AWS"] = "2020-01-01"

    def broken(address: str, headers: Mapping[str, str]) -> bytes:
        if "amazonaws" in address:
            raise OSError("no way")
        return b"{}" if "fastly" in address else fetch(address, headers)

    ranges, failures = collect(broken, known)
    assert set(failures) == {"AWS", "Fastly"}
    assert ranges.oldest == "2020-01-01"
    assert ranges.holder(ipaddress.ip_network("52.17.8.4"))
    fresh, _ = collect(broken, None)
    assert fresh.missing == ["AWS", "Fastly"]


@pytest.mark.parametrize("text", ["", "{", "[]", '{"version": 9}', '{"version": 1, "dates": {}}'])
def test_a_damaged_file_is_named(tmp_path: Path, text: str) -> None:
    (tmp_path / "ranges.json").write_text(text)
    with pytest.raises(RangesError, match="writes it again"):
        load(tmp_path / "ranges.json")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has other rights")
def test_the_file_is_private(tmp_path: Path) -> None:
    save(collect(fetch, None)[0], tmp_path / "ranges.json")
    assert stat.S_IMODE((tmp_path / "ranges.json").stat().st_mode) == 0o600
    assert [one.name for one in tmp_path.iterdir()] == ["ranges.json"]


def test_reads_a_list_as_people_and_programs_write_it() -> None:
    mine = read_list(
        entries_in("# servers\n203.0.113.5\t198.51.100.0/24 # office\n2001:db8::/32\n*.a.nl b.nl\n")
    )
    assert mine.has_address("203.0.113.5")
    assert mine.has_address("2001:db8::9")
    assert not mine.has_address("203.0.113.6")
    assert mine.has_name(dns.name.from_text("X.a.nl"))
    assert mine.has_name(dns.name.from_text("b.nl"))
    assert not mine.has_name(dns.name.from_text("a.nl"))
    assert not mine.has_name(dns.name.from_text("x.b.nl"))


@pytest.mark.parametrize("entry", ["203.0.113.5/24", "300.1.1.1", "web1", "a..nl", "1.2.3", "::x"])
def test_refuses_an_entry_that_is_nothing(entry: str) -> None:
    with pytest.raises(ListError):
        read_list([entry])


@pytest.mark.parametrize(
    ("address", "public"),
    [
        ("52.17.8.4", True),
        ("10.0.0.1", False),
        ("169.254.169.254", False),
        ("127.0.0.1", False),
        ("100.64.0.1", False),
        ("224.0.0.1", False),
        ("::ffff:10.0.0.1", False),
        ("::ffff:52.17.8.4", True),
        ("64:ff9b::a00:1", False),
        ("2002:a00:1::", False),
        ("fd00::1", False),
        ("2a00:1450::1", True),
    ],
)
def test_knows_the_internet(address: str, public: bool) -> None:
    assert is_public(address) is public


@pytest.mark.parametrize(
    ("name", "service"),
    [
        ("bucket.s3.amazonaws.com", "Amazon S3"),
        ("bucket.s3-website-eu-west-1.amazonaws.com", "Amazon S3"),
        ("bucket.s3-website.eu-central-1.amazonaws.com", "Amazon S3"),
        ("bucket.s3.eu-west-1.amazonaws.com", "Amazon S3"),
        ("x.eu-west-1.elasticbeanstalk.com", "AWS Elastic Beanstalk"),
        ("x.eu-west-1.elb.amazonaws.com", "AWS Elastic Load Balancing"),
        ("x.abc.eu-west-1.rds.amazonaws.com", "Amazon RDS"),
        ("x.github.io", "GitHub Pages"),
        ("notgithub.io", None),
        ("github.io.lapsed.org", None),
    ],
)
def test_knows_a_service_by_its_names(name: str, service: str | None) -> None:
    found = service_of([dns.name.from_text(name)])
    assert (found.name if found else None) == service


def test_services_are_complete() -> None:
    assert all(
        one.name
        and one.date
        and (one.page or one.off or one.claim is not None or one.name.startswith("AWS"))
        for one in services()
    )


ACCEPT = """
[[accept]]
zone = "winkel.nl"
name = "a"
type = "CNAME"
to = "gone.supplier.nl"
verdict = "{verdict}"
reason = "Comes back in spring"
until = {until}
"""


def accept(shop: Shop, text: str) -> list[str]:
    file = shop.place / "accept.toml"
    file.write_text(text, encoding="utf-8")
    return ["--accept", str(file)]


def test_an_accepted_finding_is_shown_and_does_not_count(shop: Shop) -> None:
    options = accept(shop, ACCEPT.format(verdict="stray", until="2999-01-01"))
    text = shop.check("a CNAME gone.supplier.nl.\n", "--mine", "52.29.0.0/16", *options, code=0)
    assert "stray, accepted: Comes back in spring" in text
    assert "1 stray" in text


@pytest.mark.parametrize(
    ("verdict", "until", "note"),
    [
        ("stray", "2020-01-01", "has passed"),
        ("not certain", "2999-01-01", 'with verdict = "stray"'),
    ],
)
def test_an_entry_that_does_nothing_is_named(
    shop: Shop, verdict: str, until: str, note: str
) -> None:
    options = accept(shop, ACCEPT.format(verdict=verdict, until=until))
    assert note in shop.check("a CNAME gone.supplier.nl.\n", *options, code=1)


def test_an_entry_about_nothing_is_named(shop: Shop) -> None:
    options = accept(shop, ACCEPT.format(verdict="stray", until="2999-01-01"))
    assert "nothing like it" in shop.check("b A 192.0.2.1\n", *options)


@pytest.mark.parametrize(
    "text",
    [
        "x",
        "[other]",
        "accept = 1",
        "accept = [1]",
        "[[accept]]\nname = 'a'",
        ACCEPT.format(verdict="in use", until="2999-01-01"),
        ACCEPT.format(verdict="stray", until="'soon'"),
        ACCEPT.format(verdict="stray", until="2999-01-01") + "settled = 1\n",
        ACCEPT.format(verdict="stray", until="2999-01-01") + "part = 1\n",
        ACCEPT.format(verdict="stray", until="2999-01-01").replace("Comes back in spring", " "),
    ],
)
def test_a_wrong_file_is_refused(shop: Shop, text: str) -> None:
    assert "accept.toml: " in shop.check("a A 192.0.2.1\n", *accept(shop, text), code=3)
