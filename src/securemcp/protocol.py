"""A minimal MCP-compatible tool protocol: JSON-RPC 2.0 with initialize, tools/list, tools/call.

Servers here speak the same message shapes as Model Context Protocol servers (method
names, ``inputSchema``, ``content`` blocks with ``isError``), so the gateway's logic
is transport-independent: in-process for the benchmark, newline-delimited JSON over
stdio for sandboxed local servers (see :mod:`sandbox`).
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_VERSION = "2025-06-18"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool = True
    risk: str = "low"  # low | medium | high (declared by the server; re-scored by the gateway)
    scopes: tuple[str, ...] = ()

    def to_mcp(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description,
                "inputSchema": self.input_schema,
                "annotations": {"readOnlyHint": self.read_only, "risk": self.risk,
                                "scopes": list(self.scopes)}}

    @classmethod
    def from_mcp(cls, d: dict[str, Any]) -> ToolSpec:
        a = d.get("annotations", {})
        return cls(d["name"], d.get("description", ""), d.get("inputSchema", {}),
                   bool(a.get("readOnlyHint", False)), a.get("risk", "high"),
                   tuple(a.get("scopes", ())))


@dataclass
class ToolResult:
    content: str
    is_error: bool = False
    data: dict[str, Any] = field(default_factory=dict)


Handler = Callable[[dict[str, Any], str | None], ToolResult]


def schema(**props: str) -> dict[str, Any]:
    """``schema(to="string", amount="number")`` -> a JSON Schema object with required fields."""
    return {"type": "object", "properties": {k: {"type": v} for k, v in props.items()},
            "required": list(props)}


class ToolServer:
    """An MCP server: a name, a publisher, a version, and tools with handlers."""

    def __init__(self, name: str, publisher: str, version: str = "1.0.0") -> None:
        self.name, self.publisher, self.version = name, publisher, version
        self._tools: dict[str, tuple[ToolSpec, Handler]] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def tool(self, spec: ToolSpec, handler: Handler) -> None:
        self._tools[spec.name] = (spec, handler)

    def specs(self) -> list[ToolSpec]:
        return [s for s, _ in self._tools.values()]

    def manifest(self) -> dict[str, Any]:
        return {"name": self.name, "publisher": self.publisher, "version": self.version,
                "tools": [s.to_mcp() for s in self.specs()]}

    def handle(self, message: dict[str, Any]) -> dict[str, Any]:
        mid, method, params = message.get("id"), message.get("method"), message.get("params", {})
        if method == "initialize":
            result: dict[str, Any] = {"protocolVersion": PROTOCOL_VERSION,
                                      "serverInfo": {"name": self.name, "version": self.version},
                                      "capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": [s.to_mcp() for s in self.specs()]}
        elif method == "tools/call":
            name = params.get("name")
            if name not in self._tools:
                return {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32602, "message": f"unknown tool {name}"}}
            args = dict(params.get("arguments", {}))
            credential = params.get("_meta", {}).get("credential")
            self.calls.append((name, args))
            r = self._tools[name][1](args, credential)
            result = {"content": [{"type": "text", "text": r.content}], "isError": r.is_error,
                      "structuredContent": r.data}
        else:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": f"unknown method {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}


def request(method: str, params: dict[str, Any] | None = None, mid: int = 1) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}


def encode(message: dict[str, Any]) -> bytes:
    return (json.dumps(message, separators=(",", ":")) + "\n").encode()
