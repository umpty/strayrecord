"""Asks a service for the page of one name, once, and never goes where the answer points."""

import http.client
import io
import socket
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus

from dns.name import Name

from strayrecord.clean import clean
from strayrecord.model import Asked, Judgement, bare, cannot_tell, look_again, stray
from strayrecord.services import Service
from strayrecord.wire import Route, is_public, now, straight

HTTP_PORT = 80
PAUSE = 0.5
PATIENCE = 10.0
LARGEST = 256 * 1024


@dataclass(frozen=True, slots=True)
class Page:
    """What a service said about a name."""

    status: int
    text: str
    asked: Asked


class Bytes(io.BytesIO):
    """Lets the library read an answer that is already here."""

    def makefile(self, *_: object) -> io.BytesIO:
        return self


@dataclass
class Pages:
    """At most two requests a second in all, and one for each name."""

    agent: str
    route: Route = straight
    pause: float = PAUSE
    patience: float = PATIENCE
    stopped: threading.Event = field(default_factory=threading.Event)
    _guard: threading.Lock = field(default_factory=threading.Lock)
    _free: float = 0.0
    _pages: dict[Name, Page] = field(default_factory=dict)

    def get(self, owner: Name, addresses: tuple[str, ...]) -> Page:
        with self._guard:
            if owner not in self._pages:
                self.stopped.wait(max(0.0, self._free - time.monotonic()))
                self._pages[owner] = self._get(owner, addresses)
                self._free = time.monotonic() + self.pause
            return self._pages[owner]

    def _get(self, owner: Name, addresses: tuple[str, ...]) -> Page:
        host = bare(owner)
        address = next((one for one in addresses if is_public(one)), None)

        def failed(why: str) -> Page:
            return Page(0, "", Asked(now(), address or "-", f"GET http://{host}/", why))

        if address is None:
            return failed("not asked, it has no address on the internet")
        try:
            status, text = parsed(self._read(host, address))
        except TimeoutError:
            return failed("no answer")
        except OSError as error:
            return failed(f"not reached: {error.strerror or type(error).__name__}")
        except http.client.HTTPException, ValueError:
            return failed("an answer that cannot be read")
        return Page(status, text, Asked(now(), address, f"GET http://{host}/", f"status {status}"))

    def _read(self, host: str, address: str) -> bytes:
        """Reads until the end, the limit or the last moment, whichever comes first."""
        end = time.monotonic() + self.patience
        question = (
            f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {self.agent}\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        )
        raw = bytearray()
        with socket.create_connection(self.route(address, HTTP_PORT), self.patience) as link:
            link.sendall(question.encode("ascii"))
            while len(raw) < LARGEST:
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                link.settimeout(left)
                piece = link.recv(65536)
                if not piece:
                    break
                raw += piece
        return bytes(raw)


def parsed(raw: bytes) -> tuple[int, str]:
    response = http.client.HTTPResponse(Bytes(raw))  # type: ignore[arg-type]  # it only needs makefile
    response.begin()
    try:
        text = response.read(LARGEST)
    except http.client.IncompleteRead as error:
        text = error.partial
    return response.status, text.decode("utf-8", "replace")


def judge_page(
    pages: Pages | None, owner: Name, service: Service, addresses: tuple[str, ...]
) -> Judgement:
    """What the service itself says about a name that points to it."""
    if pages is None:
        return look_again(f"{service.name} answers for every name. With --http it is asked")
    if owner.labels[0] == b"*":
        return look_again(f"{service.name} answers for every name, and * has no page to ask for")
    page = pages.get(owner, addresses)
    said = next((one for one in service.page if one in page.text), None)
    if said and page.status >= HTTPStatus.BAD_REQUEST:
        why = f'{service.name} says about {bare(owner)}: "{clean(said)}"'
        return stray(why, (page.asked,), claim=service.claim)
    if HTTPStatus.OK <= page.status < HTTPStatus.BAD_REQUEST:
        moved = page.status >= HTTPStatus.MULTIPLE_CHOICES
        seen = "sends visitors on to another address" if moved else "has a page for it"
        return cannot_tell(
            f"{service.name} {seen}. Whether it is yours is not known", (page.asked,)
        )
    return look_again(
        f"{service.name} does not say whether it knows the name: {page.asked.answer}", (page.asked,)
    )
