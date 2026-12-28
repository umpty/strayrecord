"""Asks a service for the page of one name, once, and never goes where the answer points."""

import http.client
import io
import socket
import threading
import time
from concurrent.futures import Future
from dataclasses import dataclass, field

from dns.name import Name

from strayrecord.model import Asked, bare
from strayrecord.wire import NOT_AGAIN, Route, is_public, now, straight

HTTP_PORT = 80
PAUSE = 0.5
PATIENCE = 10.0
LARGEST = 256 * 1024
CONNECT = 4.0
GLANCE = 0.25
GIVE_UP_AFTER = 3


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
    """At most two requests a second in all, and one for each name in a round."""

    agent: str
    route: Route = straight
    pause: float = PAUSE
    patience: float = PATIENCE
    stopped: threading.Event = field(default_factory=threading.Event)
    _guard: threading.Lock = field(default_factory=threading.Lock)
    _free: float = 0.0
    _pages: dict[Name, Future[Page]] = field(default_factory=dict)
    _silent: dict[str, int] = field(default_factory=dict)

    def start_again(self) -> None:
        """Forgets the pages, so that a second look sees what is there then."""
        self._pages.clear()

    def get(self, owner: Name, service: str, addresses: tuple[str, ...]) -> Page:
        """The page of a name. A service that is silent a few times is not asked again."""
        with self._guard:
            waiting = self._pages.get(owner)
            mine = self._pages.setdefault(owner, Future())
            turn = max(time.monotonic(), self._free)
            if waiting is None:
                self._free = turn + self.pause
        if waiting is not None:
            return waiting.result()
        page = self._nothing(owner, "stopped")
        try:
            self.stopped.wait(max(0.0, turn - time.monotonic()))
            if self._silent.get(service, 0) >= GIVE_UP_AFTER:
                page = self._nothing(owner, NOT_AGAIN)
            elif not self.stopped.is_set():
                page = self._get(owner, addresses)
        finally:
            mine.set_result(page)
        with self._guard:
            heard = bool(page.status)
            self._silent[service] = 0 if heard else self._silent.get(service, 0) + 1
        return page

    def _nothing(self, owner: Name, why: str, address: str = "-") -> Page:
        return Page(0, "", Asked(now(), address, f"GET http://{bare(owner)}/", why))

    def _get(self, owner: Name, addresses: tuple[str, ...]) -> Page:
        host = bare(owner)
        address = next((one for one in addresses if is_public(one)), None)

        def failed(why: str) -> Page:
            return self._nothing(owner, why, address or "-")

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
        first = min(self.patience, CONNECT)
        with socket.create_connection(self.route(address, HTTP_PORT), first) as link:
            link.sendall(question.encode("ascii"))
            while len(raw) < LARGEST:
                left = end - time.monotonic()
                if left <= 0 or self.stopped.is_set():
                    raise TimeoutError
                link.settimeout(min(left, GLANCE))
                try:
                    piece = link.recv(65536)
                except TimeoutError:
                    continue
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
