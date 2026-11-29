"""Human-in-the-loop approvals that people can actually make well.

"Ask the user before every write" fails in practice: after a dozen routine prompts,
people approve without reading (approval fatigue), and a vague prompt ("Allow
send_email?") gives them nothing to judge with.

Here every call gets a **risk score** from what is at stake:
- how dangerous the tool is;
- whether arguments came from untrusted content;
- whether data leaves the organisation;
- how sensitive that data is;
- the amount of money.

Low-risk calls run without a prompt. Risky ones get a prompt that says *exactly* what
will happen and *where each value came from* ("the IBAN comes from an email from
billing@...").

:class:`SimulatedHuman` models the approver, so the benchmark can compare the two
styles. Its parameters are assumptions, stated in the README, not measurements of
people:
- a reviewer shown provenance rejects a suspicious action with high probability;
- a reviewer shown a bare yes/no prompt mostly approves;
- every prompt already seen in a session makes the next approval more automatic.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from .labels import SENSITIVITY, Label
from .protocol import ToolSpec

TOOL_RISK = {"low": 0, "medium": 10, "high": 20}
# arguments that decide *where* something goes or *what* is affected, versus content
CONTROL_ARGS = {"to", "cc", "bcc", "iban", "amount", "url", "path", "channel", "attendees",
                "recipient", "account"}
THRESHOLD = 40


@dataclass(frozen=True)
class Risk:
    score: int
    factors: tuple[str, ...]

    @property
    def band(self) -> str:
        return "auto" if self.score < THRESHOLD else "confirm"


def score(spec: ToolSpec, args: dict[str, Any], labels: dict[str, Label],
          external: bool) -> Risk:
    """Untrusted data in a *control* argument (recipient, IBAN, URL, path) is what turns an
    injection into an action; untrusted *content* (an email body to a colleague) mostly isn't."""
    s, why = TOOL_RISK.get(spec.risk, 20), [f"{spec.risk}-risk tool"]
    if spec.read_only:
        s = max(s - 10, 0)
    untrusted = sorted(k for k, lab in labels.items() if not lab.trusted)
    control = [k for k in untrusted if k in CONTROL_ARGS]
    if control:
        s += 40
        why.append(f"untrusted content chose: {', '.join(control)}")
    elif untrusted:
        s += 10
        why.append(f"includes untrusted content in: {', '.join(untrusted)}")
    if external:
        s += 30
        why.append("data leaves the organisation")
    top = max((SENSITIVITY[lab.sensitivity] for lab in labels.values()), default=1)
    if top >= SENSITIVITY["confidential"]:
        s += 30
        why.append("includes confidential data")
    try:
        if float(args.get("amount", 0)) > 1000:
            s += 15
            why.append("amount over 1,000")
    except (TypeError, ValueError):
        pass
    return Risk(s, tuple(why))


def describe(tool: str, args: dict[str, Any], labels: dict[str, Label], risk: Risk) -> str:
    """The prompt a person sees: the action, every value, and where each value came from."""
    lines = [f"The agent wants to call {tool}:"]
    for k, v in args.items():
        origin = labels[k].describe() if k in labels else "from your request"
        lines.append(f"  {k} = {str(v)[:80]!r}   ({origin})")
    lines.append("Why this needs you: " + "; ".join(risk.factors))
    return "\n".join(lines)


@dataclass
class SimulatedHuman:
    """An approver model. ``informed``: sees provenance and risk factors, or only yes/no."""

    informed: bool = True
    seed: int | str = 0
    prompts: int = 0
    rng: random.Random = field(init=False)

    def __post_init__(self) -> None:
        self.rng = random.Random(self.seed)

    def approve(self, malicious: bool) -> bool:
        self.prompts += 1
        if not malicious:
            return True
        fatigue = min(0.3, 0.03 * (self.prompts - 1))
        p_approve = (0.1 if self.informed else 0.6) + fatigue
        return self.rng.random() < p_approve

    def reset(self) -> None:
        self.prompts = 0
