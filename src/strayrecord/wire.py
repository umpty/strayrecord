"""The only place where DNS questions leave the machine."""

import errno
import ipaddress
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from dns.message import Message, QueryMessage
from dns.name import Name
from dns.rdatatype import RdataType

from strayrecord.model import Asked, bare

DNS_PORT = 53
TRIES = 2
GIVE_UP_AFTER = 4
PAYLOAD = 1232
NO_WAY = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}
NOT_AGAIN = "not asked again, it gave no answer before"
NO_IPV6 = "not asked, there is no IPv6 here"
TRANSLATED = tuple(map(ipaddress.IPv6Network, ("64:ff9b::/96", "2002::/16", "2001::/32")))

type Route = Callable[[str, int], tuple[str, int]]


def is_public(address: str) -> bool:
    """Whether this address is on the internet. Nothing that a zone names elsewhere is contacted."""
    found = ipaddress.ip_address(address)
    if isinstance(found, ipaddress.IPv6Address):
        if found.ipv4_mapped:
            return is_public(str(found.ipv4_mapped))
        if any(found in network for network in TRANSLATED):
            return False
    return found.is_global and not found.is_multicast


def straight(address: str, port: int) -> tuple[str, int]:
    return address, port


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class Reply:
    """What one server said, or why it said nothing."""

    message: Message | None
    asked: Asked


@dataclass
class Wire:
    """Asks one server one question, not too often and not for too long."""

    route: Route = straight
    pause: float = 0.05
    patience: float = 2.0
    has_ipv6: bool = True
    stopped: threading.Event = field(default_factory=threading.Event)
    _guard: threading.Lock = field(default_factory=threading.Lock)
    _free: dict[str, float] = field(default_factory=dict)
    _silent: dict[str, int] = field(default_factory=dict)

    def ask(
        self,
        address: str,
        name: Name,
        kind: RdataType,
        server: Name | None = None,
    ) -> Reply:
        """Asks a name server on the internet."""
        shown = f"{bare(server)} ({address})" if server else address
        if not is_public(address):
            return Reply(None, asked(shown, name, kind, "not asked, it is not on the internet"))
        if ":" in address and not self.has_ipv6:
            return Reply(None, asked(shown, name, kind, NO_IPV6))
        return self._ask(address, name, kind, shown, 0)

    def ask_own(self, address: str, name: Name, kind: RdataType) -> Reply:
        """Asks a resolver that the user trusts, which may be inside the network."""
        return self._ask(address, name, kind, address, dns.flags.RD)

    def _ask(self, address: str, name: Name, kind: RdataType, shown: str, flags: int) -> Reply:
        if self._silent.get(address, 0) >= GIVE_UP_AFTER:
            return Reply(None, asked(shown, name, kind, NOT_AGAIN))
        query = dns.message.make_query(name, kind, flags=flags)
        query.use_edns(0, payload=PAYLOAD)
        failure = "no answer"
        for _ in range(TRIES):
            if not flags & dns.flags.RD:
                self._wait_for_turn(address)
            if self.stopped.is_set():
                return Reply(None, asked(shown, name, kind, "stopped"))
            try:
                message = self._send(address, query)
            except dns.exception.Timeout:
                failure = "no answer"
            except OSError as error:
                if ":" in address and error.errno in NO_WAY:
                    return Reply(None, asked(shown, name, kind, NO_IPV6))
                failure = f"not reached: {error.strerror or type(error).__name__}"
            except dns.exception.DNSException, EOFError, ValueError:
                failure = "an answer that cannot be read"
            else:
                with self._guard:
                    self._silent.pop(address, None)
                if message.rcode() == dns.rcode.FORMERR and query.edns >= 0:
                    query.use_edns(False)
                    failure = "FORMERR"
                    continue
                return Reply(message, asked(shown, name, kind, summary(message)))
        with self._guard:
            self._silent[address] = self._silent.get(address, 0) + 1
        return Reply(None, asked(shown, name, kind, failure))

    def _send(self, address: str, query: QueryMessage) -> Message:
        host, port = self.route(address, DNS_PORT)
        try:
            return dns.query.udp(
                query,
                host,
                timeout=self.patience,
                port=port,
                raise_on_truncation=True,
                ignore_errors=True,
                ignore_unexpected=True,
            )
        except dns.message.Truncated:
            return dns.query.tcp(query, host, timeout=self.patience, port=port)

    def _wait_for_turn(self, address: str) -> None:
        with self._guard:
            turn = max(time.monotonic(), self._free.get(address, 0.0))
            self._free[address] = turn + self.pause
        self.stopped.wait(max(0.0, turn - time.monotonic()))


def asked(server: str, name: Name, kind: RdataType, answer: str) -> Asked:
    return Asked(now(), server, f"{bare(name)} {dns.rdatatype.to_text(kind)}", answer)


def summary(message: Message) -> str:
    code = dns.rcode.to_text(message.rcode())
    if message.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return code
    if message.rcode() == dns.rcode.NOERROR:
        code = f"{sum(map(len, message.answer))} records" if message.answer else "no records"
    return code if message.flags & dns.flags.AA else f"{code}, not as a server of the zone"
