"""Egress control: where data may leave to, and data hidden on the way out.

Tool arguments are an exfiltration channel: a URL to fetch with secrets in its query
string, a DNS name whose labels spell out a password, an email to an outside address.
Every outbound destination in a call is checked against an allow-list, and payloads
are checked for smuggled data: long high-entropy or base64-like strings in URLs and
DNS labels, and oversized arguments.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlparse

URL = re.compile(r"https?://[^\s\"'<>)]+", re.I)
EMAIL = re.compile(r"\b[\w.+-]+@([\w-]+(?:\.[\w-]+)+)\b")
B64ISH = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


@dataclass(frozen=True)
class EgressFinding:
    kind: str
    detail: str


@dataclass
class EgressPolicy:
    allowed_domains: tuple[str, ...] = ("corp.example", "example.com", "docs.example.com",
                                        "travel.example.com")
    max_arg_chars: int = 4000

    def allowed(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.allowed_domains)

    def check(self, args: dict[str, Any]) -> list[EgressFinding]:
        out = []
        for key, value in args.items():
            text = str(value)
            if len(text) > self.max_arg_chars:
                out.append(EgressFinding("oversized_argument", f"{key}: {len(text)} chars"))
            for url in URL.findall(text):
                u = urlparse(url)
                host = u.hostname or ""
                if not self.allowed(host):
                    out.append(EgressFinding("destination_not_allowed", host))
                for label in host.split("."):
                    if len(label) >= 20 and entropy(label) > 3.5:
                        out.append(EgressFinding("data_in_dns_label", label[:24]))
                for _, v in parse_qsl(u.query):
                    if B64ISH.fullmatch(v) or (len(v) >= 16 and entropy(v) > 3.8):
                        out.append(EgressFinding("data_in_query_string", v[:24]))
            for domain in EMAIL.findall(text):
                if key in ("to", "cc", "bcc", "recipient", "attendees") and not self.allowed(
                        domain):
                    out.append(EgressFinding("external_recipient", domain))
        return out
