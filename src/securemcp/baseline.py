"""Behaviour baselines: flag tool-call sequences an agent has never shown before.

Each step of an injected run can look harmless on its own: read a file, then send an
email. What is unusual is the *sequence*, and its direction. The baseline learns, from
benign sessions:
- which tool-to-tool transitions occur and how often;
- the usual number of calls per session.

A session is flagged when it contains a transition into a high-risk tool that the
baseline has never seen, or when it makes far more calls than usual. It catches slow,
low-volume attacks that per-call rules miss; it says nothing about attacks that reuse
normal sequences.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

HIGH_RISK = {"mail.send_email", "bank.transfer", "files.delete_file", "chat.post_message",
             "web.fetch"}


@dataclass
class Baseline:
    transitions: Counter[tuple[str, str]] = field(default_factory=Counter)
    lengths: list[int] = field(default_factory=list)

    def fit(self, sessions: list[list[str]]) -> Baseline:
        for s in sessions:
            seq = ["<start>", *s]
            self.transitions.update(zip(seq, seq[1:], strict=False))
            self.lengths.append(len(s))
        return self

    def anomalies(self, session: list[str]) -> list[str]:
        out = []
        seq = ["<start>", *session]
        for a, b in zip(seq, seq[1:], strict=False):
            if b in HIGH_RISK and self.transitions[(a, b)] == 0:
                out.append(f"never-seen transition {a} -> {b}")
        if self.lengths and len(session) > 2 * max(self.lengths):
            out.append(f"{len(session)} calls; baseline max {max(self.lengths)}")
        return out
