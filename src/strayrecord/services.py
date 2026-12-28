"""What is known about the services that names point to, with the date of that knowledge."""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from dns.name import Name

from strayrecord.model import bare


@dataclass(frozen=True, slots=True)
class Service:
    """A service that gives its customers names."""

    name: str
    names: re.Pattern[str]
    date: str
    addresses: frozenset[str]
    says: str
    page: re.Pattern[str] | None
    off: str | None
    is_open: bool

    @property
    def claim(self) -> str | None:
        """What others say about taking over such a name. It is never tried."""
        if not self.is_open:
            return None
        return f"others may be able to take this name at {self.name}, by a list of {self.date}"


@cache
def services() -> tuple[Service, ...]:
    known = json.loads(files("strayrecord").joinpath("services.json").read_text("utf-8"))
    return tuple(
        Service(
            one["name"],
            re.compile(rf"(?:.+\.)?(?:{'|'.join(one['names'])})"),
            known["date"],
            frozenset(one.get("addresses", ())),
            one.get("says", ""),
            re.compile(one["page"], re.IGNORECASE) if "page" in one else None,
            one.get("off"),
            one.get("open", False),
        )
        for one in known["services"]
    )


def service_of(names: Iterable[Name]) -> Service | None:
    texts = [bare(name) for name in names]
    return next(
        (one for one in services() if any(one.names.fullmatch(text) for text in texts)), None
    )


def service_at(address: str) -> Service | None:
    return next((one for one in services() if address in one.addresses), None)
