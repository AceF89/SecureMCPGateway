"""Information-flow labels: where a value came from, and how sensitive it is.

Every value the agent handles carries a :class:`Label`. Values from the user's own
request are *trusted*. Anything read from a tool output (an email body, a web page, a
file someone else wrote) is *untrusted*, because an attacker may have written it.
Combining values joins their labels: the result is only as trusted as its least trusted
input and as sensitive as its most sensitive one.

Policies check labels at *sinks* (sending email, moving money, posting messages). The
question is never "does this text look malicious?" but "may data from these sources
flow to this destination?". That holds up against attacks no detector has seen.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SENSITIVITY = {"public": 0, "internal": 1, "confidential": 2, "secret": 3}


@dataclass(frozen=True)
class Label:
    sources: frozenset[str] = frozenset({"user"})
    trusted: bool = True
    sensitivity: str = "internal"

    def join(self, other: Label) -> Label:
        level = max(self.sensitivity, other.sensitivity, key=SENSITIVITY.__getitem__)
        return Label(self.sources | other.sources, self.trusted and other.trusted, level)

    def describe(self) -> str:
        trust = "trusted" if self.trusted else "untrusted"
        return f"{trust}, {self.sensitivity}, from {', '.join(sorted(self.sources))}"


USER = Label()


def tool_label(server: str, tool: str, sensitivity: str = "internal",
               trusted: bool = False) -> Label:
    return Label(frozenset({f"tool:{server}.{tool}"}), trusted, sensitivity)


@dataclass(frozen=True)
class Labeled:
    value: Any
    label: Label

    def __str__(self) -> str:
        return str(self.value)


def join_all(values: list[Labeled]) -> Label:
    out = USER
    for v in values:
        out = out.join(v.label)
    return out
