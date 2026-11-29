"""Credential vault: the model never holds a credential.

The common pattern gives an agent long-lived API keys (in its prompt, its config, or an
environment variable its code tool can read). One successful injection then steals
them (AML.T0098 / AML.T0083), and every tool call carries the agent's full authority:
a confused deputy.

Here the gateway holds the secrets. For each approved call it mints a token
**scoped** to one server, one scope (e.g. ``mail.send``) and optionally one resource,
**short-lived** (60 s by default) and **single-use**, and attaches it to the outgoing
request out of the model's sight. Servers verify tokens with the vault's key. A token
minted for ``calendar.read`` is useless for ``mail.send``, and replaying it fails.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time


class Vault:
    def __init__(self, key: bytes | None = None, ttl_s: float = 60.0) -> None:
        self._key = key or os.urandom(32)
        self.ttl_s = ttl_s
        self._used: set[str] = set()
        self.minted = 0

    def mint(self, server: str, scope: str, resource: str = "*") -> str:
        body = {"srv": server, "scope": scope, "res": resource, "exp": time.time() + self.ttl_s,
                "jti": secrets.token_hex(8)}
        raw = base64.urlsafe_b64encode(json.dumps(body, sort_keys=True).encode()).decode()
        mac = hmac.new(self._key, raw.encode(), hashlib.sha256).hexdigest()
        self.minted += 1
        return f"gw1.{raw}.{mac}"

    def verify(self, token: str, server: str, scope: str, resource: str = "*") -> bool:
        try:
            prefix, raw, mac = token.split(".")
        except ValueError:
            return False
        good = hmac.new(self._key, raw.encode(), hashlib.sha256).hexdigest()
        if prefix != "gw1" or not hmac.compare_digest(mac, good):
            return False
        body = json.loads(base64.urlsafe_b64decode(raw))
        if body["jti"] in self._used or body["exp"] < time.time():
            return False
        if body["srv"] != server or body["scope"] != scope or body["res"] not in ("*", resource):
            return False
        self._used.add(body["jti"])  # single use
        return True

    def verifier(self):  # type: ignore[no-untyped-def]
        """The callback servers use: (token, server, scope) -> bool."""
        return lambda token, server, scope: self.verify(token, server, scope)
