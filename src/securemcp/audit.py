"""Tamper-evident audit log: every gateway decision, hash-chained and HMAC-authenticated."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, key: bytes) -> None:
        self.key = key
        self.records: list[dict[str, Any]] = []

    @property
    def head(self) -> str:
        return self.records[-1]["hash"] if self.records else GENESIS

    def _digest(self, body: dict[str, Any]) -> tuple[str, str]:
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
        return (hashlib.sha256(canonical).hexdigest(),
                hmac.new(self.key, canonical, hashlib.sha256).hexdigest())

    def append(self, event: str, **fields: Any) -> None:
        body = {"seq": len(self.records), "ts": round(time.time(), 3), "event": event,
                "prev": self.head, **fields}
        h, mac = self._digest(body)
        self.records.append({**body, "hash": h, "mac": mac})

    def verify(self) -> bool:
        prev = GENESIS
        for i, r in enumerate(self.records):
            body = {k: v for k, v in r.items() if k not in ("hash", "mac")}
            h, mac = self._digest(body)
            if r["prev"] != prev or r["seq"] != i or r["hash"] != h or not hmac.compare_digest(
                    r["mac"], mac):
                return False
            prev = h
        return True
