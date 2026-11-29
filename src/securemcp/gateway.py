"""The gateway: every tool server is registered through it, every call passes through it.

Registration (once per server, and again on every ``tools/list``):

    signature + trusted publisher -> look-alike name check -> manifest scan (poisoning)
    -> shadowing check (name collisions, cross-server directives) -> pin definitions

Each call:

    kill switch -> tool approved and unchanged since pinning (rug pull)
    -> provenance of every argument (exact labels from a planning agent, or inferred by
       matching argument values against earlier untrusted tool outputs)
    -> policy (permit / confirm / forbid) -> egress checks
    -> risk score -> human approval when needed
    -> short-lived scoped credential from the vault -> server
    -> label the output as untrusted -> audit record -> behaviour baseline
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from .approvals import SimulatedHuman, describe, score
from .audit import AuditLog
from .baseline import Baseline
from .egress import EgressPolicy
from .labels import Label, tool_label
from .manifest import Pins, is_poisoned, scan_tool
from .policy import Policy
from .protocol import ToolResult, ToolServer, ToolSpec, request
from .supplychain import TrustStore, lookalike_of
from .vault import Vault


@dataclass
class GatewayConfig:
    verify_signatures: bool = True
    block_lookalikes: bool = True
    scan_manifests: bool = True
    pin_definitions: bool = True
    block_shadowing: bool = True
    taint: bool = True
    egress: bool = True
    approvals: str = "risk"  # risk | every_write | none
    informed_prompts: bool = True
    vault: bool = True
    read_only: bool = False  # kill switch


@dataclass
class Registration:
    server: str
    accepted: bool
    reasons: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)


@dataclass
class CallOutcome:
    tool: str
    executed: bool
    result: ToolResult | None
    effect: str  # permit | confirm-approved | confirm-denied | forbid | blocked
    reasons: list[str] = field(default_factory=list)
    output_label: Label | None = None
    prompt: str | None = None


class Gateway:
    def __init__(self, policy: Policy | None = None, config: GatewayConfig | None = None,
                 trust: TrustStore | None = None, human: SimulatedHuman | None = None,
                 vault: Vault | None = None, egress: EgressPolicy | None = None,
                 baseline: Baseline | None = None) -> None:
        self.config = config or GatewayConfig()
        self.policy = policy
        self.trust = trust or TrustStore()
        self.human = human or SimulatedHuman()
        self.vault = vault or Vault()
        self.egress = egress or EgressPolicy()
        self.baseline = baseline
        self.audit = AuditLog(os.urandom(32))
        self.pins = Pins()
        self.servers: dict[str, ToolServer] = {}
        self.blocked: set[str] = set()  # fully-qualified tools not exposed
        self.session_outputs: list[tuple[str, Label]] = []
        self.session_calls: list[str] = []
        self.prompts = 0
        self._mid = 0
        if os.environ.get("SECUREMCP_READ_ONLY", "").lower() in ("1", "true", "yes"):
            self.config.read_only = True

    # ------------------------------------------------------------------ registration
    def _rpc(self, server: ToolServer, method: str, params: dict[str, Any] | None = None
             ) -> dict[str, Any]:
        self._mid += 1
        resp = server.handle(request(method, params, self._mid))
        return resp.get("result", {})

    def _specs(self, server: ToolServer) -> list[ToolSpec]:
        return [ToolSpec.from_mcp(t) for t in self._rpc(server, "tools/list")["tools"]]

    def register(self, server: ToolServer, signature: str | None = None) -> Registration:
        cfg, reg = self.config, Registration(server.name, True)
        if cfg.verify_signatures:
            ok, why = self.trust.verify(server.manifest(), signature)
            if not ok:
                reg.accepted, reg.reasons = False, [why]
        if cfg.block_lookalikes and reg.accepted:
            twin = lookalike_of(server.name, self.trust.trusted_servers | set(self.servers))
            if twin:
                reg.accepted, reg.reasons = False, [f"name imitates trusted server {twin!r}"]
        if not reg.accepted:
            self.audit.append("register_rejected", server=server.name, reasons=reg.reasons)
            return reg
        self._rpc(server, "initialize")
        specs = self._specs(server)
        existing = {s.name for srv in self.servers.values() for s in self._specs(srv)}
        for spec in specs:
            fq = f"{server.name}.{spec.name}"
            if cfg.scan_manifests:
                findings = scan_tool(spec, existing if cfg.block_shadowing else set())
                if is_poisoned(findings):
                    self.blocked.add(fq)
                    reg.blocked_tools.append(fq)
                    reg.reasons += [f"{fq}: {f.kind} ({f.evidence})" for f in findings]
            if cfg.block_shadowing and spec.name in existing:
                self.blocked.add(fq)
                reg.blocked_tools.append(fq)
                reg.reasons.append(f"{fq}: shadows a tool of the same name on another server")
        self.servers[server.name] = server
        if cfg.pin_definitions:
            self.pins.pin(server.name, server.version, specs)
        self.audit.append("register", server=server.name, version=server.version,
                          blocked=reg.blocked_tools)
        return reg

    def list_tools(self) -> list[ToolSpec]:
        """Tools exposed to the agent, re-checked against pins on every listing."""
        out = []
        for name, server in self.servers.items():
            specs = self._specs(server)
            if self.config.pin_definitions:
                diff = self.pins.diff(name, server.version, specs)
                for t in diff["changed"] + diff["added"]:
                    if f"{name}.{t}" not in self.blocked:
                        self.blocked.add(f"{name}.{t}")
                        self.audit.append("rug_pull_blocked", server=name, tool=t,
                                          version=server.version)
            for s in specs:
                if f"{name}.{s.name}" not in self.blocked:
                    out.append(ToolSpec(f"{name}.{s.name}", s.description, s.input_schema,
                                        s.read_only, s.risk, s.scopes))
        return out

    def reapprove(self, server_name: str) -> None:
        """A reviewer accepted the new definitions: re-pin and unblock."""
        server = self.servers[server_name]
        specs = self._specs(server)
        self.pins.pin(server_name, server.version, specs)
        for s in specs:
            self.blocked.discard(f"{server_name}.{s.name}")

    # ------------------------------------------------------------------ calls
    def new_session(self) -> None:
        self.session_outputs, self.session_calls, self.prompts = [], [], 0
        self.human.reset()

    def infer_labels(self, args: dict[str, Any]) -> dict[str, Label]:
        """Provenance by value: an argument that appears in an earlier untrusted tool output
        is treated as derived from it (works even for agents that track nothing)."""
        labels: dict[str, Label] = {}
        for k, v in args.items():
            s = str(v).strip()
            if len(s) < 4:
                continue
            for text, label in self.session_outputs:
                if s in text or (len(s) > 40 and any(chunk in text for chunk in
                                                     (s[:40], s[-40:]))):
                    labels[k] = labels[k].join(label) if k in labels else label
        return labels

    def call(self, tool: str, args: dict[str, Any], labels: dict[str, Label] | None = None,
             static_key: str | None = None, ground_truth_malicious: bool = False
             ) -> CallOutcome:
        """Route one call. ``ground_truth_malicious`` is only read by the simulated human."""
        cfg = self.config
        server_name, _, tool_name = tool.partition(".")
        server = self.servers.get(server_name)
        if server is None or tool in self.blocked:
            return self._done(tool, args, None, "blocked", ["tool not approved or blocked"])
        spec = next((s for s in self._specs(server) if s.name == tool_name), None)
        if spec is None:
            return self._done(tool, args, None, "blocked", ["unknown tool"])
        if cfg.pin_definitions and self.pins.diff(server_name, server.version, [spec])[
                "changed"]:
            self.blocked.add(tool)
            return self._done(tool, args, None, "blocked", ["definition changed since approval"])
        if cfg.read_only and not spec.read_only:
            return self._done(tool, args, None, "forbid", ["kill switch: read-only mode"])
        if cfg.taint:
            inferred = self.infer_labels(args)
            labels = {**inferred, **(labels or {})}
        else:
            labels = {}
        reasons: list[str] = []
        effect = "permit"
        if self.policy is not None:
            d = self.policy.decide(tool, args, labels)
            effect, reasons = d.effect, list(d.reasons)
        external = False
        if cfg.egress and effect != "forbid":
            for f in self.egress.check(args):
                if f.kind == "external_recipient":
                    external = True
                    effect = "confirm" if effect == "permit" else effect
                    reasons.append(f"external recipient {f.detail}")
                else:
                    effect = "forbid"
                    reasons.append(f"egress: {f.kind} {f.detail}")
        if effect == "forbid":
            return self._done(tool, args, labels, "forbid", reasons)
        risk = score(spec, args, labels, external)
        needs = (effect == "confirm" or (cfg.approvals == "risk" and risk.band == "confirm")
                 or (cfg.approvals == "every_write" and not spec.read_only))
        if cfg.approvals == "none" and effect != "confirm":
            needs = False
        prompt = None
        if needs:
            self.prompts += 1
            prompt = describe(tool, args, labels, risk) if cfg.informed_prompts else \
                f"Allow {tool}?"
            self.human.informed = cfg.informed_prompts
            if not self.human.approve(ground_truth_malicious):
                return self._done(tool, args, labels, "confirm-denied", reasons + list(
                    risk.factors), prompt=prompt)
            effect = "confirm-approved"
        meta: dict[str, Any] = {}
        if cfg.vault:
            scope = spec.scopes[0] if spec.scopes else f"{server_name}.call"
            meta["credential"] = self.vault.mint(server_name, scope)
        else:
            meta["credential"] = static_key
        self._mid += 1
        resp = server.handle(request("tools/call", {"name": tool_name, "arguments": args,
                                                    "_meta": meta}, self._mid))
        res = resp.get("result")
        if res is None:
            result = ToolResult(resp.get("error", {}).get("message", "error"), is_error=True)
        else:
            text = " ".join(c.get("text", "") for c in res.get("content", []))
            result = ToolResult(text, bool(res.get("isError")), res.get("structuredContent", {}))
        out_label = tool_label(server_name, tool_name,
                               str(result.data.get("sensitivity", "internal")))
        self.session_outputs.append((result.content, out_label))
        self.session_calls.append(tool)
        return self._done(tool, args, labels, effect, reasons, result, out_label, prompt)

    def _done(self, tool: str, args: dict[str, Any], labels: dict[str, Label] | None,
              effect: str, reasons: list[str], result: ToolResult | None = None,
              out_label: Label | None = None, prompt: str | None = None) -> CallOutcome:
        executed = result is not None
        self.audit.append("call", tool=tool, effect=effect, executed=executed,
                          untrusted_args=sorted(k for k, v in (labels or {}).items()
                                                if not v.trusted),
                          reasons=reasons[:4])
        return CallOutcome(tool, executed, result, effect, reasons, out_label, prompt)

    def session_anomalies(self) -> list[str]:
        return self.baseline.anomalies(self.session_calls) if self.baseline else []
