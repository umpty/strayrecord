import dns.name
import pytest
from hypothesis import given
from hypothesis import strategies as st

from strayrecord import zonefile
from strayrecord.model import Zone
from strayrecord.zonefile import ZoneError, decode, read_zone

TOP = "$ORIGIN a.nl.\n@ 60 SOA n h 1 2 3 4 5\n"


def names(zone: Zone) -> list[str]:
    return [f"{one.owner.to_text()} {one.kind} {one.to}" for one in zone.records]


def fault(text: str, origin: str | None = None) -> str:
    with pytest.raises(ZoneError) as caught:
        read_zone(text, "file", dns.name.from_text(origin) if origin else None)
    return str(caught.value)


def test_reads_what_the_library_would_drop() -> None:
    text = (
        "$ORIGIN sub.a.nl.\nx A 1.2.3.4\n$ORIGIN a.nl.\n@ SOA n h 1 2 3 4 5\n"
        "y CNAME one\ny CNAME two\nz.b.nl. A 1.2.3.5\ny A 1.2.3.6\n"
    )
    assert names(read_zone(text, "file")) == [
        "x.sub.a.nl. A 1.2.3.4",
        "a.nl. SOA n.a.nl",
        "y.a.nl. CNAME one.a.nl",
        "y.a.nl. CNAME two.a.nl",
        "z.b.nl. A 1.2.3.5",
        "y.a.nl. A 1.2.3.6",
    ]


def test_reads_a_transfer_that_ends_as_it_starts() -> None:
    start = "a.nl. 60 IN SOA n.a.nl. h.a.nl. 1 2 3 4 5\n"
    assert len(read_zone(f"{start}w.a.nl. 60 IN A 1.2.3.4\n{start}", "file").records) == 2


def test_reads_generated_names_and_pieces_of_text() -> None:
    text = f'{TOP}$GENERATE 1-3 h$ A 10.0.0.$\n@ TXT ( "v=spf1 "\n "-all" )\n'
    assert len(read_zone(text, "file").records) == 5
    assert "SPF" in names(read_zone(text, "file"))[-1]


@pytest.mark.parametrize(
    ("text", "origin", "reason"),
    [
        ("", None, "no records"),
        ("w CNAME @\n", None, "--origin"),
        ("a.nl. SOA n. h. 1 2 3 4 5\nx.a.nl. MX 1 mail\n", None, "--origin"),
        ("w.a.nl. A 1.2.3.4\n", None, "no SOA"),
        (f"{TOP}$ORIGIN b.nl.\n@ SOA n h 1 2 3 4 5\n", None, "more than one zone"),
        (TOP, "b.nl", "--origin names b.nl."),
        (f"{TOP}\nw A 1.2.3.400\n", None, "line 4: "),
        (f"{TOP}w WHAT x\n", None, "line 3: unknown rdatatype"),
        (f'{TOP}w TXT "open\n', None, "line 3: "),
        (f"{TOP}w TXT (\n", None, "line 3: "),
        (f"{TOP}$INCLUDE /etc/passwd\n", None, "line 3: it includes another file"),
        (f"{TOP}w CH A 1.2.3.4\n", None, "line 3: "),
        (f"{TOP}$GENERATE 1-99999999 h$ A 10.0.0.1\n", None, "more than 20 records"),
    ],
)
def test_names_what_is_wrong(
    text: str, origin: str | None, reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(zonefile, "MOST_RECORDS", 20)
    assert reason in fault(text, origin)


@pytest.mark.parametrize("origin", [None, "a.nl"])
def test_reads_an_export_of_cloudflare(origin: str | None) -> None:
    text = "a.nl\t3600\tIN\tSOA\tn.x. h.x. 1 2 3 4 5\n\nw.a.nl.\t1\tIN\tA\t1.2.3.4\n"
    zone = read_zone(text, "file", dns.name.from_text(origin) if origin else None)
    assert zone.name.to_text() == "a.nl."
    assert names(zone) == ["a.nl. SOA n.x", "w.a.nl. A 1.2.3.4"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_reads_what_editors_write(encoding: str) -> None:
    assert decode(TOP.encode(encoding)) == TOP


@given(st.text(alphabet=st.sampled_from('a1.@$*"();\\ \t\n=:-_é\x00'), max_size=60))
def test_never_fails_in_another_way(text: str) -> None:
    try:
        zone = read_zone(TOP + text, "file")
    except ZoneError:
        return
    assert zone.name.to_text() == "a.nl."
