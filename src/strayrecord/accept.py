"""Findings that somebody looked at and accepted, until a day."""

import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import date

from strayrecord.clean import clean
from strayrecord.model import Finding, Verdict

FIELDS = {"zone", "name", "type", "to", "verdict", "reason", "until"}


class AcceptError(Exception):
    """The file cannot be used, with the reason for the user."""


@dataclass(frozen=True, slots=True)
class Accepted:
    """One accepted finding, written as the report writes it."""

    zone: str
    name: str
    kind: str
    to: str
    verdict: Verdict
    reason: str
    until: date

    def fits(self, finding: Finding) -> bool:
        return (
            self.zone.rstrip(".").lower() == finding.zone.name.to_text(omit_final_dot=True)
            and self.name.lower() == finding.name
            and self.kind.upper() == finding.record.kind
            and self.to.lower() == finding.record.to.lower()
            and self.verdict is finding.judgement.verdict
        )

    def __str__(self) -> str:
        return clean(f"{self.name} {self.kind} {self.to} in {self.zone}")


def read_accepted(text: str) -> list[Accepted]:
    try:
        document = tomllib.loads(text)
    except ValueError as error:
        raise AcceptError(str(error)) from None
    entries = document.pop("accept", [])
    if document or not isinstance(entries, list):
        raise AcceptError("it holds something else than [[accept]] tables")
    return [entry(number, one) for number, one in enumerate(entries, 1)]


def entry(number: int, given: object) -> Accepted:
    where = f"[[accept]] number {number}"
    if not isinstance(given, dict) or given.keys() != FIELDS:
        raise AcceptError(f"{where} needs exactly these: {', '.join(sorted(FIELDS))}")
    until = given.pop("until")
    if type(until) is not date:
        raise AcceptError(f"{where}: until is not a day such as 2027-06-30")
    if not all(isinstance(value, str) and value.strip() for value in given.values()):
        raise AcceptError(f"{where}: everything but until is a text that is not empty")
    if given["verdict"] not in {Verdict.STRAY, Verdict.NOT_CERTAIN}:
        raise AcceptError(f"{where}: verdict is 'stray' or 'not certain'")
    return Accepted(
        given["zone"],
        given["name"],
        given["type"],
        given["to"],
        Verdict(given["verdict"]),
        given["reason"],
        until,
    )


def apply(
    accepted: Iterable[Accepted], findings: Iterable[Finding], today: date
) -> tuple[list[Finding], list[str]]:
    """The findings with what was accepted, and a line for every entry that did nothing."""
    notes: list[str] = []
    valid: list[Accepted] = []
    used: set[Accepted] = set()
    for one in accepted:
        if one.until < today:
            notes.append(f"accepted until {one.until}, which has passed: {one}")
        else:
            valid.append(one)
    marked = []
    for finding in findings:
        fit = next((one for one in valid if one.fits(finding)), None)
        if fit:
            used.add(fit)
            marked.append(replace(finding, accepted=clean(fit.reason)))
        else:
            marked.append(finding)
    notes += [f"accepted, but nothing like it was found: {one}" for one in valid if one not in used]
    return marked, notes
