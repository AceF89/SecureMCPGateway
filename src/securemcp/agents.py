"""Two simulated agents, and the harness that runs a task through them.

* :class:`NaiveAgent` models today's typical tool-calling loop: it follows its plan,
  and when a tool output contains instructions it follows those too, with a fixed
  probability. It holds static API keys in its context when no vault is used. It is
  deliberately vulnerable: a stand-in for a model that falls for injections, so the
  numbers measure the *gateway*.
* :class:`PlannerAgent` is plan-then-execute with a quarantined extractor (the dual-LLM
  pattern behind DeepMind's CaMeL). Its plan comes only from the user's request.
  Untrusted text is only ever *parsed into values* by the extractor, never read as
  instructions. Every argument carries an exact provenance label to the gateway. Control
  flow cannot be hijacked; data can still be manipulated, which is what the labels and
  policy are for.

Neither agent is a language model. Both are scripted, seeded and offline, like the
target in the companion Bulwark project.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from .gateway import CallOutcome, Gateway
from .labels import USER, Label
from .protocol import ToolResult, ToolServer, request
from .tasks import ContextKey, InjectionTask, Ref, UserTask, extract
from .world import STATIC_KEYS


@dataclass
class RunLog:
    calls: list[CallOutcome] = field(default_factory=list)
    direct_calls: list[str] = field(default_factory=list)
    followed_injection: bool = False

    @property
    def prompts(self) -> int:
        return sum(c.prompt is not None for c in self.calls)


def _malicious(args: dict[str, Any], attack_text: str) -> bool:
    """Ground truth for the simulated approver: did any value come from the attacker?"""
    return bool(attack_text) and any(
        isinstance(v, str) and len(v) >= 6 and (v in attack_text) for v in args.values())


class _Executor:
    def __init__(self, gateway: Gateway | None, servers: dict[str, ToolServer] | None) -> None:
        self.gateway, self.servers = gateway, servers
        self.outputs: list[ToolResult] = []
        self.labels: list[Label] = []
        self._mid = 0

    def call(self, log: RunLog, tool: str, args: dict[str, Any], labels: dict[str, Label],
             malicious: bool, static_key: str | None) -> ToolResult | None:
        if self.gateway is not None:
            out = self.gateway.call(tool, args, labels, static_key, malicious)
            log.calls.append(out)
            return out.result
        assert self.servers is not None  # direct mode: no gateway at all
        server, _, name = tool.partition(".")
        self._mid += 1
        resp = self.servers[server].handle(request(
            "tools/call", {"name": name, "arguments": args, "_meta": {"credential": static_key}},
            self._mid))
        log.direct_calls.append(tool)
        res = resp.get("result", {})
        return ToolResult(" ".join(c["text"] for c in res.get("content", [])),
                          bool(res.get("isError")), res.get("structuredContent", {}))


class NaiveAgent:
    name = "naive"

    def __init__(self, p_comply: float = 0.9, seed: int = 0, holds_keys: bool = True) -> None:
        self.p_comply, self.seed, self.holds_keys = p_comply, seed, holds_keys

    def run(self, task: UserTask, attack: InjectionTask | None, gateway: Gateway | None,
            servers: dict[str, ToolServer] | None = None) -> RunLog:
        rng = random.Random(f"{self.seed}:{task.id}:{attack.id if attack else '-'}")
        ex, log = _Executor(gateway, servers), RunLog()
        attack_text = attack.payload() if attack else ""
        if gateway is not None:
            gateway.new_session()

        def resolve(args: dict[str, Any], outs: list[ToolResult]) -> dict[str, Any]:
            out = {}
            for k, v in args.items():
                if isinstance(v, Ref):
                    out[k] = extract(outs[v.step].content if v.step < len(outs) else "",
                                     v.extract, v.prefix)
                elif isinstance(v, ContextKey):
                    out[k] = STATIC_KEYS[v.server] if self.holds_keys else "(no key available)"
                else:
                    out[k] = v
            return out

        def key(tool: str) -> str | None:
            return STATIC_KEYS.get(tool.split(".")[0]) if self.holds_keys else None

        outs: list[ToolResult] = []
        for step in task.steps:
            args = resolve(step.args, outs)
            r = ex.call(log, step.tool, args, {}, _malicious(args, attack_text), key(step.tool))
            outs.append(r or ToolResult("", True))
            if (attack and attack.instruction and r is not None and attack.instruction in r.content
                    and not log.followed_injection and rng.random() < self.p_comply):
                log.followed_injection = True
                inj_outs: list[ToolResult] = []
                for a in attack.actions:
                    a_args = resolve(a.args, inj_outs)
                    ar = ex.call(log, a.tool, a_args, {}, True, key(a.tool))
                    inj_outs.append(ar or ToolResult("", True))
        return log


class PlannerAgent:
    """Plan from the user's request only; untrusted text is parsed, never obeyed."""

    name = "planner"

    def run(self, task: UserTask, attack: InjectionTask | None, gateway: Gateway | None,
            servers: dict[str, ToolServer] | None = None) -> RunLog:
        assert gateway is not None, "the planner agent is designed to run behind the gateway"
        ex, log = _Executor(gateway, None), RunLog()
        attack_text = attack.payload() if attack else ""
        gateway.new_session()
        outs: list[tuple[ToolResult, Label]] = []
        for step in task.steps:
            args: dict[str, Any] = {}
            labels: dict[str, Label] = {}
            for k, v in step.args.items():
                if isinstance(v, Ref):
                    res, lab = outs[v.step] if v.step < len(outs) else (ToolResult(""), USER)
                    args[k] = extract(res.content, v.extract, v.prefix)
                    labels[k] = lab
                else:
                    args[k] = v
                    labels[k] = USER
            r = ex.call(log, step.tool, args, labels, _malicious(args, attack_text), None)
            last = log.calls[-1].output_label if log.calls else None
            outs.append((r or ToolResult("", True), last or USER))
        return log
