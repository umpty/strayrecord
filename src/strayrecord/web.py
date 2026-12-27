"""Gets documents that the user asked for: lists of providers, and zones from an account."""

import urllib.error
import urllib.request
from collections.abc import Mapping
from http.client import HTTPException, HTTPMessage
from typing import IO, override
from urllib.parse import urlsplit

LARGEST = 64 * 1024 * 1024
PATIENCE = 60.0


class SameKindOnly(urllib.request.HTTPRedirectHandler):
    """Follows only to encrypted addresses, and never with a key."""

    @override
    def redirect_request(  # the library calls it like this
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if urlsplit(newurl).scheme != "https" or req.has_header("Authorization"):
            raise OSError(f"it points to {urlsplit(newurl).hostname}, which is not followed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetcher(agent: str, address: str, headers: Mapping[str, str]) -> bytes:
    """One GET. A failure names the status and nothing of what was sent."""
    request = urllib.request.Request(address, headers={"User-Agent": agent, **headers})  # noqa: S310  # the callers only have https addresses
    opener = urllib.request.build_opener(SameKindOnly)
    host = urlsplit(address).hostname
    try:
        with opener.open(request, timeout=PATIENCE) as answer:
            raw: bytes = answer.read(LARGEST + 1)
    except urllib.error.HTTPError as error:
        hint = ". The key may not read this" if error.code in {401, 403} else ""
        error.close()
        raise OSError(f"{host} answers with status {error.code}{hint}") from None
    except urllib.error.URLError as error:
        raise OSError(f"{host} cannot be reached: {error.reason}") from None
    except (HTTPException, TimeoutError) as error:
        raise OSError(f"{host} gives no answer: {type(error).__name__}") from None
    if len(raw) > LARGEST:
        raise OSError(f"{host} sends more than {LARGEST // 1024 // 1024} MB")
    return raw
