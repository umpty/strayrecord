"""The example of the README is what the program prints."""

import re
from pathlib import Path

from tests.conftest import Shop

README = Path(__file__).parents[1] / "README.md"
RECORDS = """@ A 52.29.1.10
www CNAME @
shop CNAME gone.azurewebsites.net.
now CNAME now.azurewebsites.net.
vpn A 52.17.8.4
@ TXT "v=spf1 include:_spf.google.com include:mail.lapsed.org -all"
lame NS ns-1.awsdns-01.com.
docs CNAME winkel.github.io.
"""


def test_the_example_is_real(shop: Shop) -> None:
    text = README.read_text(encoding="utf-8")
    entries = shop.place / "servers.txt"
    listed = re.search(r"```\n(52\.29.*?)```", text, re.DOTALL)
    assert listed
    entries.write_text(listed[1], encoding="utf-8")
    printed = shop.check(RECORDS, "--mine-file", str(entries), "--mine-is-complete", code=1)
    shown = "".join(line for line in printed.splitlines(True) if not line.startswith("Note: "))
    assert shown in text


def test_the_accepted_example_is_read(shop: Shop) -> None:
    found = re.search(r"```toml\n(.*?)```", README.read_text(encoding="utf-8"), re.DOTALL)
    assert found
    file = shop.place / "accepted.toml"
    file.write_text(found[1].replace("2027-06-30", "2999-01-01"), encoding="utf-8")
    text = shop.check("docs CNAME winkel.github.io.\n", "--accept", str(file), code=3)
    assert "accepted: Moves in spring" in text
