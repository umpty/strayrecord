"""Turns findings into text for people and into a document for programs."""

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from strayrecord.clean import LONGEST_REASON, clean
from strayrecord.model import Finding, Verdict, Zone, bare
from strayrecord.run import order

FORMAT = 1
KEEP_IT_PRIVATE = "Keep this to yourself: it shows which of your names others may be able to take."


@dataclass(frozen=True, slots=True)
class Report:
    """Everything that one run has to say."""

    version: str
    started: str
    finished: str
    zones: tuple[Zone, ...]
    findings: tuple[Finding, ...]
    notes: tuple[str, ...]
    ranges: str | None
    has_gaps: bool = False

    @property
    def open_strays(self) -> list[Finding]:
        return [one for one in self.findings if one.judgement.is_stray and one.accepted is None]

    @property
    def unsettled(self) -> list[Finding]:
        return [one for one in self.findings if not one.judgement.settled and one.accepted is None]


def document(report: Report) -> dict[str, object]:
    return {
        "format": FORMAT,
        "tool": "strayrecord",
        "version": report.version,
        "started": report.started,
        "finished": report.finished,
        "ranges": report.ranges,
        "notes": [clean(note) for note in report.notes],
        "zones": [
            {
                "name": bare(zone.name),
                "source": clean(zone.source),
                "records": len(zone.records),
                "made_by_signing": zone.left_out,
            }
            for zone in report.zones
        ],
        "summary": {
            "records": len(report.findings),
            **{verdict.replace(" ", "_"): count for verdict, count in totals(report).items()},
            "open_strays": len(report.open_strays),
            "unsettled": len(report.unsettled),
        },
        "findings": [one_finding(one) for one in sorted(report.findings, key=order)],
    }


def totals(report: Report) -> dict[str, int]:
    counts = Counter(one.judgement.verdict for one in report.findings)
    return {verdict.value: counts[verdict] for verdict in Verdict}


def one_finding(finding: Finding) -> dict[str, object]:
    judgement = finding.judgement
    return {
        "id": finding.record.id,
        "zone": bare(finding.zone.name),
        "name": finding.name,
        "type": finding.record.kind,
        "to": finding.record.to,
        "verdict": judgement.verdict.value,
        "settled": judgement.settled,
        "seems_gone": judgement.seems_gone,
        "why": clean(judgement.why, LONGEST_REASON),
        "part": judgement.part and clean(judgement.part, LONGEST_REASON),
        "claim": judgement.claim,
        "accepted": finding.accepted,
        "asked": [
            {
                "time": one.time,
                "server": clean(one.server),
                "question": clean(one.question),
                "answer": clean(one.answer),
            }
            for one in judgement.asked
        ],
    }


def lines(report: Report, *, everything: bool, quiet: bool) -> Iterator[str]:
    """Strays, then what needs a look, then what nobody can see. The rest only when asked for."""
    many = len(report.zones) > 1
    waiting = [one for one in report.findings if one.accepted is None]
    groups = (
        ("Stray", report.open_strays, True),
        ("Not certain, needs a look", report.unsettled, True),
        (
            "Not certain, cannot be seen from outside",
            [
                one
                for one in waiting
                if one.judgement.settled and one.judgement.verdict is Verdict.NOT_CERTAIN
            ],
            not quiet,
        ),
        (
            "In use",
            [one for one in waiting if one.judgement.verdict is Verdict.IN_USE],
            everything,
        ),
        ("Accepted", [one for one in report.findings if one.accepted is not None], not quiet),
    )
    for title, found, wanted in groups:
        if found and wanted:
            yield title
            for one in sorted(found, key=order):
                yield from entry(one, many)
            yield ""
    yield from (f"Note: {clean(note)}" for note in report.notes)
    yield summary(report)
    if report.open_strays or any(one.judgement.claim for one in report.findings):
        yield KEEP_IT_PRIVATE


def entry(finding: Finding, many: bool) -> Iterator[str]:
    judgement = finding.judgement
    place = f"  ({bare(finding.zone.name)})" if many else ""
    yield f"  {finding.name}  {finding.record.kind}  {finding.record.to}{place}"
    yield f"      {clean(judgement.why, LONGEST_REASON)}"
    if judgement.claim:
        yield f"      {judgement.claim}"
    if finding.accepted is not None:
        yield f"      {judgement.verdict.value}, accepted: {finding.accepted}"


def summary(report: Report) -> str:
    counts = totals(report)
    where = bare(report.zones[0].name) if len(report.zones) == 1 else f"{len(report.zones)} zones"
    said = ", ".join(f"{count} {verdict}" for verdict, count in counts.items())
    accepted = sum(one.accepted is not None for one in report.findings)
    looks = len(report.unsettled)
    left_out = sum(zone.left_out for zone in report.zones)
    ends = [
        f"{len(report.findings)} records in {where}: {said}",
        f"{looks} need{'s' if looks == 1 else ''} a look" if looks else "",
        f"{accepted} accepted" if accepted else "",
        f"{left_out} records of DNSSEC left out" if left_out else "",
    ]
    return ". ".join(end for end in ends if end)
