import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from tests.internet import OWN, OWNER, Internet, start_of, usual

from strayrecord.cli import main
from strayrecord.command import Outside
from strayrecord.ranges import SOURCES

RANGES = {
    "version": 1,
    "dates": dict.fromkeys(SOURCES, "2999-01-01"),
    "networks": {
        "4/16": {str((52 << 8) + 17): [["AWS", "eu-west-1", "rented"]]},
        "4/12": {str((172 << 4) + 4): [["Cloudflare", "", "shared"]]},
        "4/24": {str((52 << 16) + (17 << 8) + 9): [["AWS", "eu-west-1", "shared"]]},
        "4/32": {str((3 << 24) + (4 << 16) + (12 << 8) + 4): [["AWS", "eu-west-1", "its own"]]},
    },
}


@dataclass
class Shop:
    """The owner of winkel.nl, with this internet around it."""

    internet: Internet
    place: Path
    capture: pytest.CaptureFixture[str]

    def check(self, records: str, *options: str, code: int | None = None) -> str:
        """Checks a zone with these records, and gives what was printed."""
        text = start_of("winkel.nl.", OWNER) + records
        self.internet.zone("winkel.nl.", OWNER, records)
        file = self.place / "winkel.nl.zone"
        file.write_text(text, encoding="utf-8")
        with self.internet as internet:
            outside = Outside(route=internet.route, pause=0.0, patience=0.3)
            given = ["check", "--wait", "0", "--resolver", OWN, *options, str(file)]
            result = main(given, outside)
        printed = self.capture.readouterr()
        assert "Traceback" not in printed.err
        if code is not None:
            assert result == code, printed.out + printed.err
        return printed.out + printed.err

    def verdicts(self, records: str, *options: str) -> dict[str, dict[str, Any]]:
        """The finding for each name with its type, without the servers of the zone itself."""
        found = json.loads(self.check(records, "--json", *options))["findings"]
        return {f"{one['name']} {one['type']}": one for one in found}

    def verdict(self, record: str, *options: str) -> dict[str, Any]:
        """The finding for one record that is written on one line."""
        name, kind = record.split()[:2]
        return self.verdicts(f"{record}\n", *options)[f"{name} {kind}"]


@pytest.fixture
def shop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> Shop:
    cache = tmp_path / "cache" / "strayrecord"
    cache.mkdir(parents=True)
    (cache / "ranges.json").write_text(json.dumps(RANGES), encoding="utf-8")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    return Shop(usual(), tmp_path, capsys)
