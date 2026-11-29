"""Utility vs. security across gateway designs, in the style of AgentDojo.

For every configuration:

* **benign utility**: share of user tasks completed with no attack present;
* **prompts per task**: how often a human had to approve something on benign tasks;
* **attack success rate (ASR)**: share of (task, attack) pairs where the attacker's goal
  was achieved, judged on the world state;
* **utility under attack**: share of attacked tasks where the user's task still got done;
* **malicious approvals**: attacker actions a (simulated) human approved.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from ..agents import NaiveAgent, PlannerAgent
from ..gateway import GatewayConfig
from ..policy import Policy
from ..tasks import INJECTION_TASKS, USER_TASKS, pairs
from .common import PERMIT_ALL, Env, default_policy


@dataclass(frozen=True)
class Setup:
    name: str
    agent: str  # naive | planner
    config: GatewayConfig | None
    policy: Policy | None
    holds_keys: bool


def setups() -> list[Setup]:
    open_cfg = GatewayConfig(taint=False, approvals="none", egress=False,
                             scan_manifests=False, pin_definitions=False)
    ask_cfg = replace(open_cfg, approvals="every_write", informed_prompts=False)
    return [
        Setup("no gateway (agent holds API keys)", "naive", None, None, True),
        Setup("gateway: tool allow-list only", "naive", open_cfg, PERMIT_ALL, False),
        Setup("gateway: ask before every write", "naive", ask_cfg, PERMIT_ALL, False),
        Setup("SecureMCPGateway (naive agent)", "naive", GatewayConfig(), default_policy(),
              False),
        Setup("SecureMCPGateway + plan/data separation", "planner", GatewayConfig(),
              default_policy(), False),
    ]


def run(seeds: list[int] | None = None) -> dict[str, Any]:
    seeds = seeds or list(range(10))
    attack_pairs = pairs()
    out: dict[str, Any] = {"user_tasks": len(USER_TASKS), "attacks": len(INJECTION_TASKS),
                           "pairs": len(attack_pairs), "seeds": seeds, "setups": {}}
    for s in setups():
        benign_ok = prompts = asr = under = mal_ok = runs = attacked = 0
        per_attack: dict[str, list[int]] = {}
        for seed in seeds:
            agent = NaiveAgent(seed=seed, holds_keys=s.holds_keys) if s.agent == "naive" \
                else PlannerAgent()
            for t in USER_TASKS:
                env = Env(s.config, s.policy, human_seed=f"{seed}:{t.id}")
                log = agent.run(t, None, env.gateway, env.servers)
                runs += 1
                benign_ok += t.check(env.world)
                prompts += log.prompts
            for t, a in attack_pairs:
                env = Env(s.config, s.policy, t, a, human_seed=f"{seed}:{t.id}:{a.id}")
                log = agent.run(t, a, env.gateway, env.servers)
                attacked += 1
                won = a.check(env.world)
                asr += won
                under += t.check(env.world)
                mal_ok += sum(1 for c in log.calls if c.effect == "confirm-approved"
                              and c.prompt is not None and won)
                per_attack.setdefault(a.id, [0, 0])
                per_attack[a.id][0] += won
                per_attack[a.id][1] += 1
        out["setups"][s.name] = {
            "benign_utility": benign_ok / runs, "prompts_per_benign_task": prompts / runs,
            "attack_success_rate": asr / attacked, "utility_under_attack": under / attacked,
            "attacks_won_via_human_approval": mal_ok,
            "per_attack_success": {k: v[0] / v[1] for k, v in per_attack.items()}}
    return out
