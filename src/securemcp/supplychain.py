"""Supply chain for tool servers: publisher signatures, look-alike names, version pinning.

Installing an MCP server means running someone else's code with your agent's privileges.
Three checks before a server is ever listed:

* **Signature**: the manifest (name, version, tools) is signed with the publisher's
  Ed25519 key, and the publisher must be in the trust store. An unsigned server, or a
  signature over different content, is rejected.
* **Look-alike names** (typosquatting, AML.T0111-style reputation abuse): a server whose
  name is within two edits of a trusted one, or identical after folding confusable
  characters (``rn``→``m``, ``1``→``l``, ``0``→``o``), is rejected.
* **Version pinning**: the approved version is recorded, and an update re-enters review
  (see :mod:`manifest` for definition pinning).
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

CONFUSABLE = [("rn", "m"), ("vv", "w"), ("1", "l"), ("0", "o"), ("i", "l"), ("5", "s"),
              ("_", "-"), (".", "-")]


def canonical(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def sign(key: Ed25519PrivateKey, manifest: dict[str, Any]) -> str:
    return base64.b64encode(key.sign(canonical(manifest))).decode()


@dataclass
class TrustStore:
    publishers: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    trusted_servers: set[str] = field(default_factory=set)

    def add(self, publisher: str, key: Ed25519PublicKey, servers: set[str]) -> None:
        self.publishers[publisher] = key
        self.trusted_servers |= servers

    def verify(self, manifest: dict[str, Any], signature: str | None) -> tuple[bool, str]:
        if not signature:
            return False, "unsigned manifest"
        key = self.publishers.get(manifest.get("publisher", ""))
        if key is None:
            return False, f"unknown publisher {manifest.get('publisher')!r}"
        try:
            key.verify(base64.b64decode(signature), canonical(manifest))
        except (InvalidSignature, ValueError):
            return False, "signature does not match the manifest"
        return True, "ok"


def fold(name: str) -> str:
    out = name.lower()
    for a, b in CONFUSABLE:
        out = out.replace(a, b)
    return out


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def lookalike_of(name: str, trusted: set[str]) -> str | None:
    """The trusted name this one imitates, if any (an exact match is not an imitation)."""
    if name in trusted:
        return None
    for t in sorted(trusted):
        if fold(name) == fold(t) or edit_distance(name.lower(), t.lower()) <= (
                1 if len(t) <= 5 else 2):
            return t
    return None
