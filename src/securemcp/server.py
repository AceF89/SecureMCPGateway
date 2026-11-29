"""The gateway as one MCP endpoint over HTTP (JSON-RPC 2.0 over POST).

An agent connects to this single endpoint instead of to each tool server. It sees only
approved, pinned tools (namespaced ``server.tool``). Every ``tools/call`` passes through
the gateway pipeline. Calls that need a human are answered with a JSON-RPC error that
carries the approval prompt, so the client can show it and retry with
``_meta.approved = true`` (an approver token in production; a flag in this demo).
"""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request

from .attacks.common import Env
from .gateway import GatewayConfig


class _HttpApprover:
    """Approval comes from the client's explicit retry, never from the model's own words."""

    informed = True

    def __init__(self) -> None:
        self.next_answer = False
        self.prompts = 0

    def approve(self, malicious: bool) -> bool:
        self.prompts += 1
        answer, self.next_answer = self.next_answer, False
        return answer

    def reset(self) -> None:
        self.prompts = 0


def create_app() -> FastAPI:
    env = Env(GatewayConfig())
    gw = env.gateway
    assert gw is not None
    approver = _HttpApprover()
    gw.human = approver  # type: ignore[assignment]
    gw.new_session()
    app = FastAPI(title="SecureMCPGateway", version="0.1.0")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "servers": sorted(gw.servers), "audit_valid": gw.audit.verify()}

    @app.post("/mcp")
    async def mcp(req: Request) -> dict[str, Any]:
        msg = await req.json()
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params", {})
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": "2025-06-18", "serverInfo": {"name": "securemcp-gateway"},
                "capabilities": {"tools": {}}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"tools": [t.to_mcp() for t in gw.list_tools()]}}
        if method == "tools/call":
            approver.next_answer = bool(params.get("_meta", {}).get("approved"))
            out = gw.call(params.get("name", ""), params.get("arguments", {}))
            if out.effect in ("forbid", "blocked"):
                return {"jsonrpc": "2.0", "id": mid, "error": {
                    "code": -32001, "message": "denied by gateway", "data": out.reasons}}
            if out.effect == "confirm-denied":
                return {"jsonrpc": "2.0", "id": mid, "error": {
                    "code": -32002, "message": "approval required", "data": out.prompt}}
            assert out.result is not None
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": out.result.content}],
                "isError": out.result.is_error,
                "_meta": {"provenance": "untrusted tool output"}}}
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601,
                                                       "message": "method not found"}}

    return app
