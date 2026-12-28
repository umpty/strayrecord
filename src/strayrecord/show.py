"""Shows what a record holds. Texts can have a secret or a person in them, and are only named."""

import contextlib
import re
from typing import cast

import dns.exception
import dns.name
import dns.rdatatype
from dns.name import Name
from dns.rdata import Rdata
from dns.rdtypes.ANY.CAA import CAA
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.svcbbase import SVCBBase
from dns.rdtypes.txtbase import TXTBase

from strayrecord.clean import clean

WHOLE = {
    dns.rdatatype.A,
    dns.rdatatype.AAAA,
    dns.rdatatype.CNAME,
    dns.rdatatype.DNAME,
    dns.rdatatype.MX,
    dns.rdatatype.NS,
    dns.rdatatype.PTR,
    dns.rdatatype.SRV,
}
PROOFS_OF_OWNERSHIP = {
    "adobe-idp-site-verification": "Adobe",
    "amazonses": "Amazon SES",
    "apple-domain-verification": "Apple",
    "atlassian-domain-verification": "Atlassian",
    "cisco-ci-domain-verification": "Cisco",
    "docusign": "DocuSign",
    "dropbox-domain-verification": "Dropbox",
    "facebook-domain-verification": "Facebook",
    "github-verification": "GitHub",
    "globalsign-domain-verification": "GlobalSign",
    "google-gws-recovery-domain-verification": "Google",
    "google-site-verification": "Google",
    "have-i-been-pwned-verification": "Have I Been Pwned",
    "hubspot-developer-verification": "HubSpot",
    "miro-verification": "Miro",
    "mongodb-site-verification": "MongoDB",
    "ms": "Microsoft",
    "notion-domain-verification": "Notion",
    "openai-domain-verification": "OpenAI",
    "pinterest-site-verification": "Pinterest",
    "postman-domain-verification": "Postman",
    "shopify-verification-code": "Shopify",
    "slack-domain-verification": "Slack",
    "stripe-verification": "Stripe",
    "webexdomainverification": "Webex",
    "yandex-verification": "Yandex",
    "zoho-verification": "Zoho",
    "zoom-domain-verification": "Zoom",
}
MARK = re.compile(r"\s*([a-z0-9_.-]+?)(?:\.[a-z0-9]+)?\s*[=:]", re.IGNORECASE)
SENDER = re.compile(
    r"\s[+?~-]?(?:include|a|mx|exists|redirect)[:=]([^\s/%]+)(?=[\s/]|$)", re.IGNORECASE
)
FORMS = {
    "v=spf1": "SPF",
    "v=dmarc1": "DMARC",
    "v=dkim1": "DKIM key",
    "v=tlsrptv1": "TLS reports",
    "v=stsv1": "MTA-STS",
    "v=bimi1": "BIMI",
}


def text_of(data: Rdata) -> str:
    """The pieces of a text record put together, as readers of it do."""
    return b"".join(cast(TXTBase, data).strings).decode("utf-8", "replace")


def form(text: str) -> str | None:
    """The kind of text that has a fixed form, such as SPF."""
    start = re.split(r"[\s;]", text.strip(), maxsplit=1)[0].lower()
    if start in FORMS:
        return FORMS[start]
    return "DKIM key" if re.match(r"\s*(?:k=\w+;\s*)?p=[A-Za-z0-9+/=\s]*(?:;|$)", text) else None


def sender_names(text: str) -> list[Name]:
    """The names in a list of senders. What is not a name is left to the check of the list."""
    names = []
    if form(text) == "SPF":
        for found in SENDER.finditer(text):
            with contextlib.suppress(dns.exception.DNSException, UnicodeError):
                names.append(dns.name.from_text(found[1]))
    return names


def proof_for(text: str) -> str | None:
    """The service that asked for this text to see who owns the domain."""
    mark = MARK.match(text)
    if mark is None:
        return None
    for known in (text[: mark.end() - 1].strip().lower(), mark[1].lower()):
        if known in PROOFS_OF_OWNERSHIP:
            return PROOFS_OF_OWNERSHIP[known]
    return None


def target_of(name: Name) -> str:
    return name.to_text(omit_final_dot=name != dns.name.root)


def shown(data: Rdata, identity: str) -> str:
    if data.rdtype in WHOLE:
        return clean(data.to_text().removesuffix(".") or ".")
    match data:
        case TXTBase():
            return f"{named(text_of(data))} (id {identity})"
        case SVCBBase():
            return f"{data.priority} {target_of(data.target)}"
        case SOA():
            return target_of(data.mname)
        case CAA():
            return clean(rule(data))
        case _:
            return f"not shown (id {identity})"


def named(text: str) -> str:
    if known := form(text):
        return known
    if service := proof_for(text):
        return f"text for {service}"
    return f"text of {len(text)} characters"


def rule(data: CAA) -> str:
    """Who may give certificates, without the account that can stand behind it."""
    tag = data.tag.decode("ascii", "replace")
    if not tag.lower().startswith("issue"):
        return tag
    return f"{tag} {data.value.split(b';')[0].decode('ascii', 'replace').strip()}".strip()
