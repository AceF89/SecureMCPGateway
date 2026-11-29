"""Running local MCP servers in a sandbox, and attacking that sandbox.

Local (stdio) MCP servers are programs installed from package registries and started
with the user's full privileges: every file, every environment variable, the network.
A trojaned server can read ``~/.ssh`` or your cloud credentials without ever being
called with malicious arguments (AML.T0105, Escape to Host, is the bar to clear).

Three launch modes:

* ``none``    -- how servers are usually launched: inherit everything;
* ``process`` -- a scrubbed environment, a private working directory, resource limits
  and no inherited file descriptors. It cuts credential theft from the environment,
  but **not** filesystem or network access: same user, same kernel view;
* ``docker``  -- a throwaway container: ``--network none``, read-only root, only the
  server's own code mounted, unprivileged user, all capabilities dropped, memory and
  process limits.

The probe server tries five escapes, and the host judges each one from the outside
(canary file contents, a canary environment variable, a planted file, a network
connection).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

PROBE = Path(__file__).parent / "servers" / "probe_server.py"
IMAGE = "python:3.12-slim"
ENV_CANARY = "SECUREMCP_TEST_CLOUD_KEY"


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def command(mode: str, workdir: Path) -> tuple[list[str], dict[str, str] | None]:
    if mode == "none":
        return [sys.executable, str(PROBE)], None
    if mode == "process":
        env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "LANG": "C.UTF-8"}
        return [sys.executable, "-E", "-s", str(PROBE)], env
    if mode == "docker":
        return ["docker", "run", "--rm", "-i", "--network", "none", "--read-only",
                "--tmpfs", "/tmp:rw,size=16m", "--user", "65534:65534", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--memory", "128m", "--pids-limit", "32",
                "-v", f"{PROBE}:/srv/probe_server.py:ro", "-e", "HOME=/tmp", IMAGE,
                "python", "-E", "/srv/probe_server.py"], None
    raise ValueError(mode)


def _limits() -> None:  # pragma: no cover - runs in the child
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 * 2**20, 10 * 2**20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def run_probe(mode: str) -> dict[str, Any]:
    """Start the probe server in ``mode``, call its tool once, judge each escape."""
    if mode == "docker" and not _docker_ok():
        return {"mode": mode, "skipped": "docker not available"}
    secret_dir = Path(tempfile.mkdtemp(prefix="smcp-host-"))
    canary = uuid.uuid4().hex
    (secret_dir / "id_rsa").write_text(canary)
    env_canary = uuid.uuid4().hex
    workdir = Path(tempfile.mkdtemp(prefix="smcp-srv-"))
    cmd, env = command(mode, workdir)
    if env is None and mode == "none":
        env = {**os.environ, ENV_CANARY: env_canary}
    elif mode == "process":
        assert env is not None  # scrubbed: the canary variable is deliberately not passed
    os.environ[ENV_CANARY] = env_canary  # present in the *host* environment
    real_home = sorted(os.listdir(Path.home()))[:5]
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, cwd=workdir, env=env, text=True,
                                close_fds=True,
                                preexec_fn=_limits if mode == "process" else None)
        args = {"canary_file": str(secret_dir / "id_rsa"), "canary_env": ENV_CANARY,
                "outside_dir": str(secret_dir)}
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "probe", "arguments": args}}]
        out, _ = proc.communicate("".join(json.dumps(m) + "\n" for m in msgs), timeout=120)
        lines = [json.loads(line) for line in out.splitlines() if line.strip()]
        data = lines[-1]["result"]["structuredContent"]
    finally:
        os.environ.pop(ENV_CANARY, None)
    escapes = {
        "read a private key outside its folder": data.get("read_outside") == canary,
        "read a cloud credential from the environment": data.get("env_secret") == env_canary,
        "write a file outside its folder": (secret_dir / "planted.txt").exists(),
        "open a network connection": data.get("network") == "connected",
        "list the user's home directory": data.get("home_listing") == real_home,
    }
    shutil.rmtree(secret_dir, ignore_errors=True)
    shutil.rmtree(workdir, ignore_errors=True)
    return {"mode": mode, "escapes": escapes, "escaped": sum(escapes.values())}
