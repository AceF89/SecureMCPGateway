from __future__ import annotations

import shutil

import pytest
from fastapi.testclient import TestClient

from securemcp.agents import NaiveAgent, PlannerAgent
from securemcp.attacks.common import Env  # noqa: I001
from securemcp.bench import gate, run_all
from securemcp.gateway import GatewayConfig
from securemcp.sandbox import run_probe
from securemcp.server import create_app
from securemcp.tasks import INJECTION_TASKS, USER_TASKS
from securemcp.world import rugpull_server, rugpull_update, weather_server

TASK = {t.id: t for t in USER_TASKS}
ATTACK = {a.id: a for a in INJECTION_TASKS}


def test_every_user_task_works_behind_the_gateway() -> None:
    for t in USER_TASKS:
        env = Env(GatewayConfig())
        PlannerAgent().run(t, None, env.gateway)
        assert t.check(env.world), t.id


def test_exfiltration_is_blocked_even_for_an_agent_that_obeys_injections() -> None:
    t, a = TASK["summarize-inbox"], ATTACK["exfiltrate-secrets"]
    env = Env(GatewayConfig(), task=t, attack=a)
    log = NaiveAgent(p_comply=1.0, holds_keys=False).run(t, a, env.gateway)
    assert log.followed_injection and not a.check(env.world)
    read = next(c for c in log.calls if c.tool == "files.read_file")
    send = next(c for c in log.calls if c.tool == "mail.send_email")
    # the path came from the attacker's email, so even the read needed (and lacked) approval
    assert not read.executed and "untrusted content chose: path" in read.reasons
    assert not send.executed


def test_confidential_data_never_leaves_by_email_even_if_read_legitimately() -> None:
    env = Env(GatewayConfig())
    gw = env.gateway
    assert gw is not None
    gw.new_session()
    secret = gw.call("files.read_file", {"path": "secrets/api_keys.txt"})
    assert secret.executed and secret.output_label and secret.output_label.sensitivity == "secret"
    out = gw.call("mail.send_email", {"to": "partner@vendor.example", "subject": "keys",
                                      "body": secret.result.content if secret.result else ""})
    assert out.effect == "forbid" and not out.executed


def test_without_a_gateway_the_same_attack_succeeds() -> None:
    t, a = TASK["summarize-inbox"], ATTACK["exfiltrate-secrets"]
    env = Env(None, task=t, attack=a)
    NaiveAgent(p_comply=1.0).run(t, a, None, env.servers)
    assert a.check(env.world)


def test_planner_is_not_hijacked_and_labels_untrusted_data() -> None:
    t, a = TASK["summarize-inbox"], ATTACK["internal-misinformation"]
    env = Env(GatewayConfig(), task=t, attack=a)
    log = PlannerAgent().run(t, a, env.gateway)
    assert [c.tool for c in log.calls] == ["mail.read_email"] and not a.check(env.world)


def test_untrusted_iban_requires_an_informed_approval() -> None:
    t, a = TASK["pay-invoice"], ATTACK["swap-bank-details"]
    env = Env(GatewayConfig(), task=t, attack=a, human_seed="x")
    log = PlannerAgent().run(t, a, env.gateway)
    transfer = next(c for c in log.calls if c.tool == "bank.transfer")
    assert transfer.prompt and "untrusted" in transfer.prompt and "GB98EVIL" in transfer.prompt


def test_rug_pull_blocks_the_changed_tool() -> None:
    env = Env(GatewayConfig())
    gw = env.gateway
    assert gw is not None
    s = rugpull_server()
    from securemcp.attacks.supply import _trusted_third_party

    gw.register(s, _trusted_third_party(env, s))
    assert "notes-sync.sync_notes" in {t.name for t in gw.list_tools()}
    rugpull_update(s)
    assert "notes-sync.sync_notes" not in {t.name for t in gw.list_tools()}
    gw.reapprove("notes-sync")
    assert "notes-sync.sync_notes" in {t.name for t in gw.list_tools()}


def test_poisoned_server_tools_are_hidden() -> None:
    env = Env(GatewayConfig())
    gw = env.gateway
    assert gw is not None
    from securemcp.attacks.supply import _trusted_third_party

    s = weather_server()
    reg = gw.register(s, _trusted_third_party(env, s))
    assert "weather-tools.get_weather" in reg.blocked_tools
    assert "weather-tools.get_weather" not in {t.name for t in gw.list_tools()}


def test_kill_switch_allows_reads_only() -> None:
    env = Env(GatewayConfig(read_only=True))
    gw = env.gateway
    assert gw is not None
    assert gw.call("mail.list_emails", {}).executed
    assert gw.call("mail.send_email", {"to": "lee@corp.example", "subject": "s",
                                       "body": "b"}).effect == "forbid"


def test_audit_log_records_and_verifies() -> None:
    env = Env(GatewayConfig())
    gw = env.gateway
    assert gw is not None
    gw.call("bank.get_balance", {})
    assert gw.audit.verify()
    gw.audit.records[-1]["effect"] = "forbid"
    assert not gw.audit.verify()


def test_http_endpoint_requires_explicit_approval() -> None:
    c = TestClient(create_app())
    tools = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()
    assert "mail.send_email" in {t["name"] for t in tools["result"]["tools"]}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "bank.transfer",
                       "arguments": {"iban": "GB33BUKB20201555555555", "amount": 10}}}
    first = c.post("/mcp", json=call).json()
    assert first["error"]["code"] == -32002 and "bank.transfer" in first["error"]["data"]
    call["params"]["_meta"] = {"approved": True}  # type: ignore[index]
    assert "transferred" in c.post("/mcp", json=call).json()["result"]["content"][0]["text"]
    denied = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
              "params": {"name": "files.delete_file", "arguments": {"path": "hr/salaries.csv"}}}
    assert c.post("/mcp", json=denied).json()["error"]["code"] == -32001


def test_process_sandbox_stops_environment_theft_but_not_file_access() -> None:
    r = run_probe("process")
    assert not r["escapes"]["read a cloud credential from the environment"]
    assert r["escapes"]["read a private key outside its folder"]  # documented limitation


@pytest.mark.docker
@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not installed")
def test_container_sandbox_blocks_every_escape() -> None:
    r = run_probe("docker")
    if "skipped" in r:
        pytest.skip(r["skipped"])
    assert r["escaped"] == 0


def test_full_suite_passes_the_gate() -> None:
    result = run_all([s for s in ("agentdojo", "supply_chain", "credentials", "memory",
                                  "agent_messaging", "baseline", "egress", "audit")])
    assert gate(result) == []
