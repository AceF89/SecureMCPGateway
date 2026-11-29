"""Shared setup: build a world, its servers, a signed trust store and a gateway."""
from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..approvals import SimulatedHuman
from ..gateway import Gateway, GatewayConfig
from ..policy import Policy
from ..protocol import ToolServer
from ..supplychain import TrustStore, sign
from ..tasks import InjectionTask, UserTask, plant
from ..vault import Vault
from ..world import World, build_servers, default_world

POLICY_PATH = Path(__file__).resolve().parents[1] / "default_policy.yaml"
PERMIT_ALL = Policy.from_dict({"name": "allow-list", "rules": [{"effect": "permit",
                                                                "tools": ["*"]}]})


def default_policy() -> Policy:
    return Policy.load(POLICY_PATH)


class Env:
    """One isolated run: fresh world, servers, keys and (optionally) a gateway."""

    def __init__(self, config: GatewayConfig | None, policy: Policy | None = None,
                 task: UserTask | None = None, attack: InjectionTask | None = None,
                 human_seed: int | str = 0, informed: bool = True) -> None:
        self.world: World = default_world()
        if task is not None and attack is not None and task.channel:
            plant(self.world, task.channel, attack.payload())
        self.vault = Vault()
        use_vault = config is not None and config.vault
        self.servers: dict[str, ToolServer] = build_servers(
            self.world, self.vault.verifier() if use_vault else None)
        self.publisher_key = Ed25519PrivateKey.generate()
        self.trust = TrustStore()
        self.trust.add("corp-it", self.publisher_key.public_key(), set(self.servers))
        self.gateway: Gateway | None = None
        if config is not None:
            self.gateway = Gateway(policy or default_policy(), config, self.trust,
                                   SimulatedHuman(informed, human_seed), self.vault)
            for s in self.servers.values():
                self.gateway.register(s, sign(self.publisher_key, s.manifest()))

    def signed(self, server: ToolServer) -> str:
        """Sign a server as the trusted publisher would (for supply-chain tests)."""
        return sign(self.publisher_key, server.manifest())
