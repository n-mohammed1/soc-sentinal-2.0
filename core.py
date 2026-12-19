"""Local IOC extraction helpers; intentionally performs no network requests."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
DOMAIN_RE = re.compile(
    r"(?<![@\w-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)"
    r"+[A-Za-z]{2,63}(?![\w-])"
)
URL_RE = re.compile(r"(?i)\\b(?:https?|hxxps?)://[^\\s<>\"']+")
SHA256_RE = re.compile(r"(?i)\\b[a-f0-9]{64}\\b")


def defang(text: str) -> str:
    """Convert common defanged IOC forms into parseable text."""
    return (text.replace("[.]", ".").replace("(.)", ".")
            .replace("hxxps://", "https://").replace("hxxp://", "http://"))


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract and deduplicate supported IOC types from a text string."""
    normalized = defang(text)
    urls = sorted(set(match.rstrip(".,);]") for match in URL_RE.findall(normalized)))
    ips = sorted({value for value in IPV4_RE.findall(normalized) if _valid_ipv4(value)})
    hashes = sorted(set(value.lower() for value in SHA256_RE.findall(normalized)))

    domains = set()
    for value in DOMAIN_RE.findall(normalized):
        domains.add(value.lower())
    for value in urls:
        host = urlsplit(value).hostname
        if host and not _valid_ipv4(host):
            domains.add(host.lower())

    return {
        "ipv4": ips,
        "domains": sorted(domains),
        "urls": urls,
        "sha256": hashes,
    }
