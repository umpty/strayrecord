import io
import os
import signal
import stat
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest
from tests.conftest import Shop
from tests.test_lists import fetch

from strayrecord.cli import main
from strayrecord.command import Outside, cache_file
from strayrecord.ranges import SOURCES

SCRIPT = Path(sys.executable).with_name("strayrecord")
ZONE = "tests/one.zone"
GONE = "a CNAME gone.azurewebsites.net.\n"
ALL_MINE = ["--mine", "52.29.0.0/16"]


def run(*given: str, text: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run([SCRIPT, *given], check=False, capture_output=True, text=True, input=text)


def test_prints_version() -> None:
    assert run("--version").stdout == f"{version('strayrecord')}\n"


def test_help_names_every_exit_code() -> None:
    assert all(f"{code} " in run("check", "--help").stdout for code in range(4))


@pytest.mark.parametrize(
    ("given", "reason"),
    [
        ([], "required"),
        (["check"], "required"),
        (["check", "x", "--unknown"], "unrecognized"),
        (["check", "x", "--wait", "-1"], "not a number"),
        (["check", "x", "--wait", "x"], "not a number of seconds"),
        (["check", ZONE, "--resolver", "x"], "does not appear to be"),
        (["check", "x", "--origin", "a..b"], "not a name"),
        (["check", "x", "--origin", "."], "root is not"),
        (["check", "x", "--mine", "web1"], "with a dot"),
        (["check", "x", "--mine-is-complete"], "needs a list"),
        (["check", "x", "--quiet", "--all"], "exclude"),
        (["check", "-", "-"], "once"),
        (["check", "-", "--mine-file", "-"], "once"),
        (["check", "x\x1b[31m", "--no\x1b[31m"], "\\u{1b}"),
    ],
)
def test_refuses_wrong_usage(given: list[str], reason: str) -> None:
    result = run(*given)
    assert result.returncode == 2
    assert reason in result.stderr
    assert "\x1b" not in result.stderr


def test_names_a_file_that_cannot_be_read(tmp_path: Path) -> None:
    (tmp_path / "latin").write_bytes(b"\n; \xe9\n")
    for given in ("nothing", ".", "latin"):
        result = run("check", str(tmp_path / given))
        assert result.returncode == 3
        assert str(tmp_path / given) in result.stderr
        assert "Traceback" not in result.stderr


def test_the_result_is_in_the_exit_code(shop: Shop) -> None:
    shop.check(GONE, *ALL_MINE, code=1)
    shop.check("a A 10.0.0.1\n", *ALL_MINE, code=3)
    shop.check("a A 52.29.0.9\n", *ALL_MINE, code=0)


def test_quiet_still_names_what_was_not_checked(shop: Shop) -> None:
    records = 'a A 10.0.0.1\nb TXT "x"\nc A 52.29.0.9\n'
    text = shop.check(records, "--quiet", *ALL_MINE, code=3)
    assert "10.0.0.1" in text
    assert "text of" not in text
    assert "52.29.0.9" not in text
    assert "52.29.0.9" in shop.check(records, "--all", *ALL_MINE, code=3)


def test_the_file_is_only_for_its_owner(shop: Shop) -> None:
    file = shop.place / "report.txt"
    file.write_text("old")
    file.chmod(0o644)
    assert shop.check(GONE, *ALL_MINE, "--output", str(file), code=1) == ""
    assert "Keep this to yourself" in file.read_text(encoding="utf-8")
    if sys.platform != "win32":
        assert stat.S_IMODE(file.stat().st_mode) == 0o600


def test_a_file_that_cannot_be_written_is_named(shop: Shop) -> None:
    file = shop.place / "not" / "there"
    assert str(file) in shop.check(GONE, "--output", str(file), code=3)


def test_reads_the_standard_input(shop: Shop, monkeypatch: pytest.MonkeyPatch) -> None:
    class Input:
        buffer = io.BytesIO(b"@ SOA n h 1 2 3 4 5\na A 192.0.2.1\n")

    monkeypatch.setattr(sys, "stdin", Input())
    with shop.internet as internet:
        outside = Outside(route=internet.route, pause=0.0, patience=0.3)
        code = main(["check", "-", "--origin", "winkel.nl", "--resolver", "10.0.0.53"], outside)
    assert code == 0
    assert "2 records in winkel.nl" in shop.capture.readouterr().out


def test_two_zones_are_told_apart(shop: Shop) -> None:
    other = shop.place / "other.nl"
    other.write_text("$ORIGIN other.nl.\n@ SOA n h 1 2 3 4 5\nb A 10.9.9.9\n")
    text = shop.check(GONE, *ALL_MINE, str(other), code=1)
    assert "10.9.9.9  (other.nl)" in text
    assert "in 2 zones" in text


def test_the_same_zone_twice_is_refused(shop: Shop) -> None:
    file = shop.place / "again"
    file.write_text("$ORIGIN winkel.nl.\n@ SOA n h 1 2 3 4 5\n")
    assert "given twice" in shop.check(GONE, str(file), code=2)


def test_keeps_the_lists_of_providers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = tmp_path / "x" / "ranges.json"
    given = ["ranges", "--ranges", str(file)]
    assert main(given, Outside(fetch=fetch)) == 0
    assert f"{len(SOURCES)} providers" in capsys.readouterr().out

    def broken(*_: object) -> bytes:
        raise OSError("no way out")

    before = file.read_bytes()
    assert main(given, Outside(fetch=broken)) == 3
    assert "AWS: no way out, the list from before stays" in capsys.readouterr().err
    assert file.read_bytes() == before
    file.write_text("{")
    assert main(given, Outside(fetch=fetch)) == 0


def test_a_list_that_is_named_has_to_be_there(shop: Shop) -> None:
    text = shop.check(GONE, "--ranges", str(shop.place / "none"), code=3)
    assert "is not there" in text
    (shop.place / "bad").write_text("{")
    assert "is damaged" in shop.check(GONE, "--ranges", str(shop.place / "bad"), code=3)


def test_finds_the_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    assert cache_file({"XDG_CACHE_HOME": "/x"}) == Path("/x/strayrecord/ranges.json")
    for system, part in (("darwin", "Caches"), ("linux", ".cache"), ("win32", "Local")):
        monkeypatch.setattr(sys, "platform", system)
        assert part in cache_file({}).parts


def test_stops_quietly_when_output_is_closed() -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = subprocess.run([SCRIPT, "--help"], check=False, stdout=writer, stderr=-1)
    finally:
        os.close(writer)
    assert (result.returncode, result.stderr) == (0, b"")


def test_reports_output_that_cannot_be_written() -> None:
    with Path(os.devnull).open("rb") as read_only:
        result = subprocess.run([SCRIPT, "--help"], check=False, stdout=read_only, stderr=-1)
    assert result.returncode == 3
    assert result.stderr.startswith(b"strayrecord: ")


@pytest.mark.skipif(sys.platform == "win32", reason="there is no shell that closes it")
def test_fails_without_output() -> None:
    result = subprocess.run(["/bin/sh", "-c", '"$0" >&-', SCRIPT], check=False, capture_output=True)
    assert result.returncode == 1
    assert result.stderr.endswith(b": there is no standard output\n")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such signals")
@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_stops_at_once(tmp_path: Path, number: signal.Signals) -> None:
    """A pipe that nobody writes to holds the program at a known place."""
    pipe = tmp_path / "pipe"
    if sys.platform != "win32":
        os.mkfifo(pipe)
    process = subprocess.Popen([SCRIPT, "check", str(pipe)], stderr=subprocess.PIPE)
    writer = os.open(pipe, os.O_WRONLY)
    process.send_signal(number)
    os.close(writer)
    assert process.stderr
    assert b"Traceback" not in process.stderr.read()
    process.stderr.close()
    assert process.wait(30) == 128 + number
