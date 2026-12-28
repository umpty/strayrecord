"""A small internet on this machine: name servers and web servers behind made up addresses."""

import selectors
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from types import TracebackType
from typing import Self

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.zone
from dns.message import Message
from dns.name import Name

from strayrecord.resolve import ROOT_SERVERS

ROOTS = tuple(ROOT_SERVERS.values())
TOPS = ("192.5.6.30", "192.12.94.30")
CLOUD = ("40.90.4.1", "64.4.48.1")
OWNER = ("52.29.1.1", "52.29.2.2")
WEB = "20.50.1.1"
OWN = "10.0.0.53"

type Zones = dict[Name, dns.zone.Zone]
type Answer = Callable[[Message], Message | None]


def start_of(name: str, servers: tuple[str, ...]) -> str:
    text = f"$ORIGIN {name}\n$TTL 60\n@ SOA ns1 h 1 2 3 4 5\n"
    return text + "".join(
        f"@ NS ns{number}\nns{number} A {address}\n" for number, address in enumerate(servers, 1)
    )


def given_to(name: str, servers: tuple[str, ...]) -> str:
    return "".join(
        f"{name} NS ns{number}.{name}\nns{number}.{name} A {address}\n"
        for number, address in enumerate(servers, 1)
    )


def answer_from(zones: Zones, query: Message) -> Message:
    """What a name server with these zones says, by RFC 1034."""
    reply = dns.message.make_response(query)
    question = query.question[0]
    name = question.name.canonicalize()
    homes = [origin for origin in zones if name.is_subdomain(origin)]
    if not homes:
        reply.set_rcode(dns.rcode.REFUSED)
        return reply
    origin = max(homes, key=lambda one: len(one.labels))
    zone = zones[origin]
    for depth in range(len(origin.labels) + 1, len(name.labels) + 1):
        above = name.split(depth)[1]
        cut = zone.get_rrset(above, dns.rdatatype.NS)
        if cut:
            reply.authority.append(cut)
            for one in cut:
                glue = zone.get_rrset(one.target, dns.rdatatype.A)
                if glue:
                    reply.additional.append(glue)
            return reply
    reply.flags |= dns.flags.AA
    owner = name
    if not any(node.is_subdomain(name) for node in zone.nodes):
        owner = dns.name.Name((b"*", *name.parent().labels))
    found = zone.get_rrset(owner, question.rdtype) or zone.get_rrset(owner, dns.rdatatype.CNAME)
    if found:
        reply.answer.append(dns.rrset.from_rdata_list(name, found.ttl, list(found)))
        return reply
    start = zone.get_rrset(origin, dns.rdatatype.SOA)
    assert start
    reply.authority.append(start)
    if not any(node.is_subdomain(name) for node in zone.nodes) and owner not in zone.nodes:
        reply.set_rcode(dns.rcode.NXDOMAIN)
    return reply


def fails(query: Message) -> Message:
    reply = dns.message.make_response(query)
    reply.set_rcode(dns.rcode.SERVFAIL)
    return reply


def is_silent(_: Message) -> None:
    return None


@dataclass
class Resolver:
    """The resolver of a network, which knows some names that the internet does not."""

    knows: set[str] = field(default_factory=set)
    invents: bool = False

    def __call__(self, query: Message) -> Message:
        reply = dns.message.make_response(query)
        name = query.question[0].name
        if self.invents or name.to_text() in self.knows:
            reply.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "10.1.2.3"))
        else:
            reply.set_rcode(dns.rcode.NXDOMAIN)
        return reply


@dataclass
class Internet:
    """Servers by address. Every question is kept, so a test can see what was asked."""

    servers: dict[str, Answer] = field(default_factory=dict)
    zones: dict[str, Zones] = field(default_factory=dict)
    pages: dict[str, bytes] = field(default_factory=dict)
    asked: list[tuple[str, str, str]] = field(default_factory=list)
    requests: list[bytes] = field(default_factory=list)
    _ports: dict[tuple[str, int], int] = field(default_factory=dict)
    _selector: selectors.BaseSelector = field(default_factory=selectors.DefaultSelector)
    _sockets: list[socket.socket] = field(default_factory=list)
    _thread: threading.Thread | None = None
    _done: bool = False

    def zone(self, name: str, servers: tuple[str, ...], text: str) -> None:
        zone = dns.zone.from_text(
            start_of(name, servers) + text, origin=name, relativize=False, check_origin=False
        )
        for address in servers:
            self.zones.setdefault(address, {})[dns.name.from_text(name)] = zone

    def route(self, address: str, port: int) -> tuple[str, int]:
        found = self._ports.get((address, port))
        if found is None:
            raise OSError(65, "No route to host")
        return "127.0.0.1", found

    def __enter__(self) -> Self:
        self._done = False
        self._selector = selectors.DefaultSelector()
        for address, zones in self.zones.items():
            self.servers.setdefault(address, lambda query, held=zones: answer_from(held, query))  # type: ignore[misc]  # a default argument binds it
        for address in self.servers:
            self._open(address, 53, socket.SOCK_DGRAM)
        self._open(WEB, 80, socket.SOCK_STREAM)
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._done = True
        assert self._thread
        self._thread.join()
        for one in self._sockets:
            one.close()
        self._sockets.clear()
        self._selector.close()

    def _open(self, address: str, port: int, kind: socket.SocketKind) -> None:
        opened = socket.socket(socket.AF_INET, kind)
        opened.bind(("127.0.0.1", 0))
        if kind == socket.SOCK_DGRAM:
            stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                stream.bind(opened.getsockname())
            except OSError:
                stream.close()
                opened.close()
                self._open(address, port, kind)
                return
            self._listen(stream, address)
        self._ports[address, port] = opened.getsockname()[1]
        self._listen(opened, address)

    def _listen(self, opened: socket.socket, address: str) -> None:
        if opened.type == socket.SOCK_STREAM:
            opened.listen()
        self._sockets.append(opened)
        self._selector.register(opened, selectors.EVENT_READ, address)

    def _serve(self) -> None:
        while not self._done:
            for key, _ in self._selector.select(0.02):
                opened = key.fileobj
                assert isinstance(opened, socket.socket)
                if opened.type == socket.SOCK_DGRAM:
                    self._datagram(opened, key.data)
                else:
                    self._stream(opened, key.data)

    def _reply(self, address: str, raw: bytes) -> Message | None:
        query = dns.message.from_wire(raw)
        question = query.question[0]
        self.asked.append(
            (address, question.name.to_text(), dns.rdatatype.to_text(question.rdtype))
        )
        return self.servers[address](query)

    def _datagram(self, opened: socket.socket, address: str) -> None:
        raw, client = opened.recvfrom(4096)
        reply = self._reply(address, raw)
        if reply is not None:
            wire = reply.to_wire(max_size=65535)
            if len(wire) > 1232:
                short = dns.message.make_response(dns.message.from_wire(raw))
                short.flags |= dns.flags.TC
                wire = short.to_wire()
            opened.sendto(wire, client)

    def _stream(self, opened: socket.socket, address: str) -> None:
        link, _ = opened.accept()
        with link:
            link.settimeout(5)
            if address == WEB:
                raw = link.recv(4096)
                self.requests.append(raw)
                host = raw.partition(b"Host: ")[2].partition(b"\r\n")[0].decode()
                link.sendall(self.pages.get(host, b"HTTP/1.1 200 OK\r\n\r\nhello"))
                return
            with link.makefile("rb") as stream:
                raw = stream.read(int.from_bytes(stream.read(2), "big"))
            reply = self._reply(address, raw)
            if reply is not None:
                wire = reply.to_wire(max_size=65535)
                link.sendall(len(wire).to_bytes(2, "big") + wire)


def usual() -> Internet:
    """An internet with a cloud, a supplier and a customer called winkel.nl."""
    internet = Internet()
    tops = ("com", "net", "nl", "io", "org", "aws")
    internet.zone(".", ROOTS, "".join(given_to(f"{top}.", TOPS) for top in tops))
    given = {
        "com": ("herokuapp", "awsdns-01", "google", "amazonaws"),
        "net": ("azurewebsites", "trafficmanager"),
        "nl": ("supplier",),
        "io": ("github",),
        "org": (),
        "aws": ("acm-validations",),
    }
    for top, names in given.items():
        text = "".join(given_to(f"{name}.{top}.", CLOUD) for name in names)
        if top == "nl":
            text += given_to("winkel.nl.", OWNER)
        internet.zone(f"{top}.", TOPS, text)
    for name, text in {
        "azurewebsites.net.": f"now A {WEB}\n",
        "trafficmanager.net.": "chained CNAME gone.azurewebsites.net.\n",
        "github.io.": f"* A {WEB}\n",
        "herokuapp.com.": f"* A {WEB}\n",
        "google.com.": f'mail A {WEB}\n_spf TXT "v=spf1 ip4:20.50.0.0/16 -all"\n',
        "awsdns-01.com.": f"ns-8 A {CLOUD[0]}\n",
        "amazonaws.com.": "",
        "acm-validations.aws.": "",
        "supplier.nl.": '_spf TXT "v=spf1 include:mail.lapsed.org -all"\nmail A 20.50.1.9\n',
    }.items():
        internet.zone(name, CLOUD, text)
    internet.servers[OWN] = Resolver()
    return internet
