"""Findings that somebody looked at and accepted, until a day."""

import json
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import date

from strayrecord.clean import clean
from strayrecord.model import Finding, Verdict

OPTIONAL = {"settled", "seems_gone", "part", "claim"}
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
    settled: bool
    seems_gone: bool
    part: str | None
    claim: str | None

    def is_about(self, finding: Finding) -> bool:
        return (
            self.zone.rstrip(".").lower() == finding.zone.name.to_text(omit_final_dot=True)
            and self.name.lower() == finding.name
            and self.kind.upper() == finding.record.kind
            and self.to.lower() == finding.record.to.lower()
        )

    def changes(self, finding: Finding) -> list[str]:
        """What is said now and was not accepted. With anything here the entry does not count."""
        judgement = finding.judgement
        now = {
            "verdict": judgement.verdict.value,
            "settled": judgement.settled,
            "seems_gone": judgement.seems_gone,
            "part": judgement.part,
            "claim": judgement.claim,
        }
        then = {
            "verdict": self.verdict.value,
            "settled": self.settled,
            "seems_gone": self.seems_gone,
            "part": self.part,
            "claim": self.claim,
        }
        return [f"{key} = {json.dumps(now[key])}" for key in now if now[key] != then[key]]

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
    if not isinstance(given, dict) or given.keys() - OPTIONAL != FIELDS:
        raise AcceptError(
            f"{where} needs these: {', '.join(sorted(FIELDS))}, "
            f"and can have these: {', '.join(sorted(OPTIONAL))}"
        )
    until = given.pop("until")
    settled = given.pop("settled", True)
    seems_gone = given.pop("seems_gone", given["verdict"] == Verdict.STRAY)
    if type(settled) is not bool or type(seems_gone) is not bool:
        raise AcceptError(f"{where}: settled and seems_gone are true or false")
    if type(until) is not date:
        raise AcceptError(f"{where}: until is not a day such as 2027-06-30")
    if not all(isinstance(value, str) and value.strip() for value in given.values()):
        raise AcceptError(f"{where}: everything else is a text that is not empty")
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
        settled,
        seems_gone,
        given.get("part"),
        given.get("claim"),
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
        about = [one for one in valid if one.is_about(finding)]
        fit = next((one for one in about if not one.changes(finding)), None)
        if fit:
            used.add(fit)
            marked.append(replace(finding, accepted=clean(fit.reason)))
        else:
            used.update(about)
            notes += [
                f"accepted, and now it is different: {one}, with {', '.join(one.changes(finding))}"
                for one in about
            ]
            marked.append(finding)
    notes += [f"accepted, but nothing like it was found: {one}" for one in valid if one not in used]
    return marked, notes
