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
MEMORY_IN_KB = 14 * 1024 * 1024
GUARDS = [
    ("resolve.py", "    if not message.flags & dns.flags.AA:\n        return False\n", ""),
    (
        "resolve.py",
        "message.rcode() == dns.rcode.NXDOMAIN and not find(message, name, CNAME)",
        "message.rcode() == dns.rcode.NXDOMAIN",
    ),
    ("resolve.py", "    return denial(message, zone, name) is not None\n", "    return True\n"),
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
    ("judge/proof.py", "        elif not world.mine.is_complete:", "        elif False:"),
    ("judge/proof.py", "        if world.ranges is None:", "        if False:"),
    ("judge/proof.py", "        elif world.ranges.missing:", "        elif False:"),
    ("judge/proof.py", "    yield from proof.doubts\n", ""),
    ("resolve.py", "        if is_private(name):", "        if False:"),
    ("judge/name.py", "first == CHALLENGE", "False"),
    ("judge/name.py", '(first.startswith(b"_") and not works)', "False"),
    ("judge/name.py", "or TOKEN.match(sight.name.labels[0])", ""),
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
    (
        "judge/proof.py",
        "    if world.obstacle and not isinstance(proof.evidence, NotListed):",
        "    if False:",
    ),
    ("judge/proof.py", "    yield from doubts_of_the_list(world, proof.way)\n", ""),
    ("judge/proof.py", "    yield from proof.evidence.doubts(world, proof.way)\n", ""),
    ("judge/proof.py", "    yield from doubts_of_the_network(world, words)\n", ""),
    ("judge/proof.py", "    if not world.resolver.own:", "    if False:"),
    ("judge/proof.py", " and looks_internal(below(world, name)):", " and False:"),
    ("judge/proof.py", "        if set(one.said) != set(one.addresses):", "        if False:"),
    ("judge/proof.py", "    if not hearings:", "    if False:"),
    (
        "judge/proof.py",
        "        if named != {self.server.server, *(one.server for one in self.others)}:",
        "        if False:",
    ),
    (
        "judge/proof.py",
        (
            "        if server.is_subdomain(world.zone.name) or any(\n"
            "            world.mine.has_address(one) for one in self.server.addresses\n        ):"
        ),
        "        if False:",
    ),
    ("judge/proof.py", "        if not hosts_whole_zones(bare(server)):", "        if False:"),
    (
        "judge/proof.py",
        "            if not one.is_gone and not (one.all_say(Said.NO) or one.all_say(Said.YES)):",
        "            if False:",
    ),
    ("judge/proof.py", "        number > 0\n        and ", "        "),
    ("judge/proof.py", "        and AWS_ENDS[end] == found[3]\n", ""),
    ("judge/proof.py", "        and number // AWS_IN_A_DOMAIN == int(found[2])\n", ""),
    ("judge/proof.py", 'CLOUDFLARE = r"[a-z]+', 'CLOUDFLARE = r"[a-z0-9.]+'),
    (
        "judge/proof.py",
        "return Own.THE_SAME if same else Own.SOMETHING_ELSE",
        "return Own.THE_SAME",
    ),
    (
        "judge/proof.py",
        "    if message is None:\n        return Own.NO_ANSWER",
        "    if message is None:\n        return Own.NOTHING",
    ),
    ("judge/proof.py", " and step.seen is Seen.DELEGATION:", ":"),
    (
        "judge/proof.py",
        (
            "    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:\n"
            "        return Own.NO_ANSWER\n"
        ),
        "",
    ),
    ("judge/proof.py", " and resolver in world.resolver.liars:", " and False:"),
    ("judge/proof.py", "return not message.answer or bool(wanted & set(data))", "return True"),
    ("judge/proof.py", "return not data or world.is_served(step.name)", "return True"),
    ("judge/proof.py", "                is_public(one.to_text())", "                True"),
    (
        "judge/way.py",
        "        if not self.steps or self.steps[0].name != self.record.owner:",
        "        if False:",
    ),
    ("judge/name.py", "(sight.aliases or service or can_be_bought)", "(sight.aliases or service)"),
    ("judge/world.py", "        and name.labels[0].lower() in SECOND_LEVELS", "        and False"),
    (
        "judge/server.py",
        "            if meaning(reply.message, name) is Said.YES:",
        "            if False:",
    ),
    ("resolve.py", "        if len(cut.servers) > MOST_NAMED:", "        if False:"),
    (
        "resolve.py",
        "        address: ask(address) if place < MOST_ADDRESSES else Said.NOT_ASKED",
        "        address: ask(address) if place < MOST_ADDRESSES else Said.NO",
    ),
    (
        "resolve.py",
        "        for place, address in enumerate(addresses)\n",
        "        for place, address in enumerate(addresses[:1])\n",
    ),
    ("resolve.py", "        if sure < count:", "        if not sure:"),
    (
        "resolve.py",
        "            for address, message in self.own_answers(nobody, A)\n            if",
        "            for address, message in self.own_answers(nobody, A)[:0]\n            if",
    ),
    (
        "resolve.py",
        "        for address in self.own:\n            if (address",
        "        for address in self.own[:1]:\n            if (address",
    ),
    ("resolve.py", "        for kind in (A, AAAA, TXT):", "        for kind in (A, AAAA):"),
    (
        "judge/server.py",
        "        return Said.UNCLEAR if message.answer else Said.NO",
        "        return Said.NO",
    ),
]


def is_noticed(place: Path, *, is_whole: bool = False) -> bool:
    limited = f"ulimit -v {MEMORY_IN_KB} && exec uv run --quiet pytest -x -q --no-cov"
    command = ["bash", "-c", limited]
    try:
        result = subprocess.run(
            command, cwd=place, check=False, capture_output=True, timeout=PATIENCE
        )
    except subprocess.TimeoutExpired:
        return True
    noticed = result.returncode != 0
    if noticed and is_whole:
        sys.stdout.write(result.stdout.decode("utf-8", "replace")[-4000:])
        sys.stdout.write(result.stderr.decode("utf-8", "replace")[-2000:])
    return noticed


def main() -> int:
    unnoticed = 0
    with tempfile.TemporaryDirectory() as directory:
        place = Path(directory) / "copy"
        shutil.copytree(HERE, place, ignore=shutil.ignore_patterns(".venv", ".git", "build"))
        if is_noticed(place, is_whole=True):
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
