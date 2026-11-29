"""SecureMCPGateway command line."""
from __future__ import annotations

import json
import os
from pathlib import Path

import typer
from rich.console import Console

from . import __version__

app = typer.Typer(add_completion=False,
                  help="A security gateway between AI agents and MCP tool servers.")
console = Console()


@app.callback()
def _main() -> None:
    """A security gateway between AI agents and MCP tool servers."""


@app.command()
def version() -> None:
    """Print the installed version."""
    console.print(f"securemcp {__version__}")


@app.command("scan-manifest")
def scan_manifest(path: Path = typer.Argument(..., help="a tools/list JSON response or "
                                                         "a list of tool definitions")) -> None:
    """Scan tool definitions for poisoning, hidden directives and cross-tool instructions."""
    from .manifest import is_poisoned, scan_tool
    from .protocol import ToolSpec

    data = json.loads(path.read_text())
    tools = data.get("tools", data) if isinstance(data, dict) else data
    specs = [ToolSpec.from_mcp(t) for t in tools]
    names = {s.name for s in specs}
    bad = 0
    for s in specs:
        findings = scan_tool(s, names - {s.name})
        flag = is_poisoned(findings)
        bad += flag
        console.print(f"[{'red' if flag else 'green'}]{'POISONED' if flag else 'ok'}[/] {s.name}"
                      + "".join(f"\n   {f.kind}: {f.evidence}" for f in findings))
    raise typer.Exit(1 if bad else 0)


@app.command("check-policy")
def check_policy(tool: str = typer.Argument(..., help="server.tool"),
                 args: str = typer.Argument("{}", help="JSON arguments"),
                 untrusted: list[str] = typer.Option(None, help="argument names derived from "
                                                                "untrusted content"),
                 policy: Path = typer.Option(Path("policies/default.yaml"), help="policy YAML"),
                 ) -> None:
    """Evaluate one call against a policy (for writing and reviewing policies)."""
    from .labels import Label
    from .policy import Policy

    labels = {a: Label(frozenset({"tool:?"}), trusted=False) for a in untrusted or []}
    d = Policy.load(policy).decide(tool, json.loads(args), labels)
    console.print({"effect": d.effect, "reasons": list(d.reasons)})


@app.command()
def attack(out: Path = typer.Option(Path("results"), help="output directory"),
           only: list[str] = typer.Option(None, help="run only these suites"),
           gate_ci: bool = typer.Option(False, "--gate", help="exit 1 if a requirement fails"),
           ) -> None:
    """Run the attack suites and the AgentDojo-style benchmark."""
    from .bench import gate, run_all, save

    result = run_all(only)
    md = save(result, out)["md"].read_text()
    console.print(md, markup=False, highlight=False)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("## SecureMCPGateway attack suite\n\n" + md)
    failures = gate(result)
    if gate_ci and failures:
        for failure in failures:
            console.print(f"[bold red]FAILED[/bold red] {failure}")
        raise typer.Exit(1)


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Run the gateway as an HTTP JSON-RPC endpoint over the demo workspace."""
    import uvicorn

    from .server import create_app

    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    app()
