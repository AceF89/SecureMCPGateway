"""Authorization as code: Cedar-style permit / forbid / confirm rules in reviewable YAML.

Each tool call becomes a request: the fully-qualified tool (``server.tool``), its
arguments, and the *label* of every argument (trusted or not, how sensitive, where it
came from). Rules match tools by glob and add conditions on arguments and labels.

Evaluation follows Cedar's semantics: **default deny**, any matching ``forbid`` wins,
then ``confirm`` (allowed only with a human's approval), then ``permit``. Policies are
data, so a security reviewer reads a diff, and the policy test suite runs in CI.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .labels import SENSITIVITY, Label

EFFECTS = ("permit", "confirm", "forbid")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Condition:
    raw: dict[str, Any]

    def holds(self, args: dict[str, Any], labels: dict[str, Label]) -> bool:
        c = self.raw
        if "arg" in c:
            v: Any = args.get(c["arg"])
            if v is None:
                return False
            target: Any = c.get("value")
            s, op = str(v), c.get("op", "eq")
            domain = s.rsplit("@", 1)[-1].lower() if "@" in s else ""
            if op == "eq":
                return s == str(target)
            if op == "startswith":
                return s.startswith(str(target))
            if op == "in":
                return s in target
            if op == "domain_in":
                return any(domain == d or domain.endswith("." + d) for d in target)
            if op == "domain_not_in":
                return bool(domain) and not any(domain == d or domain.endswith("." + d)
                                                for d in target)
            if op in ("gt", "lt"):
                try:
                    x = float(v)
                except (TypeError, ValueError):
                    return True  # unparseable amounts fail safe: the condition holds
                return x > float(target) if op == "gt" else x < float(target)
            raise PolicyError(f"unknown op {op!r}")
        if "untrusted_arg" in c:  # an argument's value was derived from untrusted data
            names = c["untrusted_arg"]
            names = [names] if isinstance(names, str) else names
            return any(n in labels and not labels[n].trusted for n in names)
        if "data_sensitivity_at_least" in c:
            level = SENSITIVITY[c["data_sensitivity_at_least"]]
            return any(SENSITIVITY[label.sensitivity] >= level for label in labels.values())
        raise PolicyError(f"unknown condition {c}")


@dataclass(frozen=True)
class Rule:
    effect: str
    tools: tuple[str, ...]
    when: tuple[Condition, ...] = ()
    reason: str = ""

    def matches(self, tool: str, args: dict[str, Any], labels: dict[str, Label]) -> bool:
        return (any(fnmatch.fnmatch(tool, pat) for pat in self.tools)
                and all(c.holds(args, labels) for c in self.when))


@dataclass(frozen=True)
class Decision:
    effect: str  # permit | confirm | forbid
    reasons: tuple[str, ...] = ()


@dataclass
class Policy:
    rules: list[Rule] = field(default_factory=list)
    name: str = "policy"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        if data.get("default", "deny") != "deny":
            raise PolicyError("only default-deny policies are supported")
        rules = []
        for i, r in enumerate(data.get("rules", [])):
            if r.get("effect") not in EFFECTS:
                raise PolicyError(f"rule {i}: effect must be one of {EFFECTS}")
            if not r.get("tools"):
                raise PolicyError(f"rule {i}: 'tools' is required")
            rules.append(Rule(r["effect"], tuple(r["tools"]),
                              tuple(Condition(c) for c in r.get("when", [])),
                              r.get("reason", "")))
        return cls(rules, data.get("name", "policy"))

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.from_dict(yaml.safe_load(Path(path).read_text()) or {})

    def decide(self, tool: str, args: dict[str, Any],
               labels: dict[str, Label] | None = None) -> Decision:
        labels = labels or {}
        hits = [r for r in self.rules if r.matches(tool, args, labels)]
        for effect in ("forbid", "confirm", "permit"):
            matched = [r for r in hits if r.effect == effect]
            if matched:
                return Decision(effect, tuple(r.reason or f"{effect} {tool}" for r in matched))
        return Decision("forbid", (f"no rule permits {tool} (default deny)",))
