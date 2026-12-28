"""Takes away every guard, one at a time, and looks whether a test notices.

It runs on a worker of GitHub, because a program without its guards can do anything.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parents[1]
PATIENCE = 600
GUARDS = [
    ("resolve.py", "    if not message.flags & dns.flags.AA:\n        return False\n", ""),
    (
        "resolve.py",
        "message.rcode() == dns.rcode.NXDOMAIN and not find(message, name, CNAME)",
        "message.rcode() == dns.rcode.NXDOMAIN",
    ),
    ("resolve.py", "    return denial(message, zone, name) is not None\n", "    return True\n"),
    ("resolve.py", "if knows is not False:", "if knows:"),
    ("resolve.py", "    if not server.is_subdomain(zone):\n        return ()\n", ""),
    ("resolve.py", "if self.wire.ask_own(NOBODY, ROOT, SOA).message:", "if False:"),
    ("wire.py", "        if not is_public(address):", "        if False:"),
    ("run.py", "    if not second.is_stray:", "    if False:"),
    ("run.py", "        if again:", "        if False:"),
    ("resolve.py", "if rrset.rdclass == dns.rdataclass.IN", ""),
    (
        "cli.py",
        'nothing is known\\n")\n        return NOT_FINISHED',
        'nothing is known\\n")\n        return FOUND',
    ),
    ("judge/name.py", "sight.zone == dns.name.root,", "False,"),
    ("judge/name.py", "service and service.off,", "False,"),
    ("judge/name.py", "    if is_top(sight.zone):", "    if True:"),
    ("judge/name.py", "    if not world.is_served(world.zone.name):", "    if False:"),
    ("judge/address.py", "    if holder and holder.use is Use.SHARED:", "    if False:"),
    ("judge/address.py", "    if holder and holder.use is Use.ITS_OWN:", "    if False:"),
    ("judge/address.py", "    if world.mine.touches(network):", "    if False:"),
    ("judge/address.py", "    if not is_public(str(network.network_address)):", "    if False:"),
    ("page.py", "if is_public(one)", "if True"),
    ("store.py", "0o600", "0o644"),
    ("web.py", ' or req.has_header("Authorization")', ""),
    ("account.py", '    if parts.scheme != "https" and', "    if False and"),
    ("accept.py", "if one.until < today:", "if False:"),
    (
        "report.py",
        "and one.accepted is None]\n\n    @property\n    def unsettled",
        "]\n\n    @property\n    def unsettled",
    ),
    ("zonefile.py", "    if len(tops) > 1:", "    if False:"),
    ("show.py", ".split(b';')[0]", ""),
    ("clean.py", "unicodedata.category(sign) in HIDDEN", "False"),
    ("judge/proof.py", "        if world.mine.covers(name):", "        if False:"),
    ("judge/proof.py", "        if looks_internal(name):", "        if False:"),
    ("judge/proof.py", "        elif not world.mine.is_complete:", "        elif False:"),
    ("judge/proof.py", "        if world.ranges is None:", "        if False:"),
    ("judge/proof.py", "        elif world.ranges.missing:", "        elif False:"),
    ("judge/proof.py", "    yield from proof.doubts\n", ""),
    ("resolve.py", "            silent += exists is None", "            silent += 0"),
    ("resolve.py", "            for kind in (A, AAAA, TXT):", "            for kind in (A, AAAA):"),
    ("resolve.py", "for name in (*sight.aliases, sight.name):", "for name in (sight.name,):"),
    ("resolve.py", "        if not self.own or self.own_makes_up_names:", "        if False:"),
    ("resolve.py", "        if is_private(name):", "        if False:"),
    ("judge/name.py", "first == CHALLENGE", "False"),
    ("judge/name.py", '(first.startswith(b"_") and not works)', "False"),
    ("judge/name.py", "or TOKEN.match(sight.name.labels[0])", ""),
    (
        "judge/server.py",
        "        return Says.UNCLEAR if message.answer else Says.NO",
        "        return Says.NO",
    ),
    ("judge/server.py", "    if Says.YES in below.said:", "    if False:"),
    ("judge/server.py", "is_your_own(world, server, addresses),\n        f", "False,\n        f"),
    ("judge/server.py", ": others,", ": None,"),
    ("judge/server.py", ": world.resolver.own_finds_zone(zone),", ": False,"),
    ("judge/server.py", "not knows_zones and not below.all_say(Says.NO)", "False"),
    ("judge/server.py", "not knows_zones and len(used) > MOST_NAMES", "False"),
    ("judge/server.py", "return () if zone == world.zone.name else (zone,)", "return ()"),
    ("judge/page.py", " and page.status >= HTTPStatus.BAD_REQUEST", ""),
    ("page.py", "            while len(raw) < LARGEST:", "            while True:"),
    ("page.py", "if left <= 0 or self.stopped.is_set():", "if self.stopped.is_set():"),
    ("page.py", "if left <= 0 or self.stopped.is_set():", "if left <= 0:"),
    ("page.py", "if self._silent.get(service, 0) >= GIVE_UP_AFTER:", "if False:"),
    ("wire.py", "                ignore_errors=True,\n", ""),
    ("wire.py", "                ignore_unexpected=True,\n", ""),
    ("run.py", "                self.pages.start_again()\n", "                pass\n"),
    ("run.py", "    if (first.part, first.claim) != (second.part, second.claim):", "    if False:"),
    ("accept.py", "if now[key] != then[key]", "if False"),
    (
        "model.py",
        '            if any(record.kind == "NS" for record in self.at(name)):',
        "            if False:",
    ),
    ("command.py", "or report.has_gaps ", ""),
    ("cli.py", "        if error.errno != CLOSED_PIPE:\n            raise\n", "        raise\n"),
    (
        "report.py",
        "if not one.judgement.settled and one.accepted is None",
        "if not one.judgement.settled",
    ),
]


def is_noticed(place: Path) -> bool:
    command = ["uv", "run", "--quiet", "pytest", "-x", "-q", "--no-cov"]
    try:
        result = subprocess.run(
            command, cwd=place, check=False, capture_output=True, timeout=PATIENCE
        )
    except subprocess.TimeoutExpired:
        return True
    return result.returncode != 0


def main() -> int:
    unnoticed = 0
    with tempfile.TemporaryDirectory() as directory:
        place = Path(directory) / "copy"
        shutil.copytree(HERE, place, ignore=shutil.ignore_patterns(".venv", ".git", "build"))
        if is_noticed(place):
            sys.exit("the tests fail with every guard in its place")
        for name, guard, without in GUARDS:
            file = place / "src" / "strayrecord" / name
            text = file.read_text(encoding="utf-8")
            if guard not in text:
                sys.exit(f"{name} has no such guard: {guard}")
            file.write_text(text.replace(guard, without, 1), encoding="utf-8")
            if not is_noticed(place):
                unnoticed += 1
                sys.stdout.write(f"nobody notices in {name}: {guard.strip()}\n")
                sys.stdout.flush()
            file.write_text(text, encoding="utf-8")
    sys.stdout.write(f"{len(GUARDS)} guards, {unnoticed} without a test\n")
    return min(unnoticed, 1)


if __name__ == "__main__":
    sys.exit(main())
