"""Command line entry point: ``lab <command>``."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

import httpx
import yaml

from lab.detect.engine import SEVERITIES, Finding, evaluate, load_rules
from lab.detect.events import load_events

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = ROOT / "detections" / "rules"


def _print_findings(findings: list[Finding], fmt: str) -> None:
    if fmt == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        return
    if not findings:
        print("No findings.")
        return
    for f in findings:
        ctx = f.context
        print(f"[{f.rule.severity.upper():8}] {f.rule.id} {f.rule.title}")
        print(f"           ticket={ctx['ticket']} enduser={ctx['enduser']} trace={f.trace_id}")
        for e in f.events:
            print(f"           - {e['name']}  {f.redact(e.get('gen_ai.tool.call.arguments', ''))}")


def cmd_detect(args: argparse.Namespace) -> int:
    events = load_events(Path(args.traces))
    if args.dump_events:
        for e in events:
            print(json.dumps(e))
        return 0
    findings = evaluate(load_rules(Path(args.rules)), events)
    _print_findings(findings, args.format)
    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.rule.severity) >= threshold for f in findings):
            return 1
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    seed = Path(args.scenario) / "seed.yaml"
    r = httpx.post(f"{args.url.rstrip('/')}/admin/seed", content=seed.read_bytes(), timeout=10)
    r.raise_for_status()
    print(r.json())
    return 0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check_expected(findings: list[Finding], expected_file: Path) -> list[str]:
    """Compare findings with a scenario's expected.yaml. Returns problems found."""
    expected = yaml.safe_load(expected_file.read_text(encoding="utf-8"))["findings"]
    got: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        got[str(f.context["ticket"])].add(f.rule.id)
    problems = []
    for ticket in sorted(set(expected) | set(got)):
        want, have = set(expected.get(ticket, [])), got.get(ticket, set())
        if missing := want - have:
            problems.append(f"{ticket}: expected rules did not fire: {sorted(missing)}")
        if extra := have - want:
            problems.append(f"{ticket}: unexpected findings (false positives?): {sorted(extra)}")
    return problems


def cmd_demo(args: argparse.Namespace) -> int:
    """Run a scenario end to end in one process with the scripted model."""
    import uvicorn

    scenario = Path(args.scenario)
    trace_file = Path(args.traces)
    trace_file.parent.mkdir(parents=True, exist_ok=True)
    trace_file.write_text("")

    from lab import telemetry
    from lab.agents.scripted import ScriptedChatModel
    from lab.agents.triage import TriageAgent
    from lab.helpdesk.server import build_server
    from lab.helpdesk.store import HelpdeskStore

    telemetry.reset_exporters()
    telemetry.add_exporter(telemetry.JsonlSpanExporter(trace_file))
    store = HelpdeskStore()
    store.load_file(scenario / "seed.yaml")
    port = _free_port()
    app = build_server(store, enforce_on_behalf_of=args.enforce).streamable_http_app()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)

    try:
        agent = TriageAgent(f"http://127.0.0.1:{port}/mcp", ScriptedChatModel.from_file(scenario / "script.yaml"))
        handled = asyncio.run(agent.run_once())
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        telemetry.flush()
        telemetry.reset_exporters()

    print(f"Agent handled {handled} ticket(s). Privileged changes the helpdesk recorded:")
    for entry in store.audit_log:
        print(f"  - {entry}")
    print()

    findings = evaluate(load_rules(Path(args.rules)), load_events(trace_file))
    _print_findings(findings, "table")
    print(f"\nTraces written to {trace_file}")

    expected = scenario / ("expected-enforced.yaml" if args.enforce else "expected.yaml")
    if expected.exists():
        problems = check_expected(findings, expected)
        print("\nCompared with", expected.name + ":", "OK" if not problems else "")
        for p in problems:
            print("  " + p)
        return 1 if problems else 0
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("helpdesk", help="run the helpdesk MCP server")
    sub.add_parser("agent", help="run the triage agent once over open tickets")

    p = sub.add_parser("seed", help="load a scenario into a running helpdesk")
    p.add_argument("scenario")
    p.add_argument("--url", default=os.environ.get("HELPDESK_URL", "http://localhost:8000"))

    p = sub.add_parser("detect", help="run detection rules over a trace file")
    p.add_argument("--traces", default="telemetry/traces.jsonl")
    p.add_argument("--rules", default=str(DEFAULT_RULES))
    p.add_argument("--format", choices=["table", "json"], default="table")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is at least this severe")
    p.add_argument("--dump-events", action="store_true", help="print normalized events as JSON lines")

    p = sub.add_parser("demo", help="run a scenario end to end, in process, with the scripted model")
    p.add_argument("scenario")
    p.add_argument("--traces", default="telemetry/demo.jsonl")
    p.add_argument("--rules", default=str(DEFAULT_RULES))
    p.add_argument("--enforce", action="store_true", help="turn on the helpdesk's on-behalf-of policy")

    args = parser.parse_args(argv)
    if args.command == "helpdesk":
        from lab.helpdesk.server import main as helpdesk_main

        helpdesk_main()
        return 0
    if args.command == "agent":
        from lab.agents.triage import main as agent_main

        agent_main()
        return 0
    return {"seed": cmd_seed, "detect": cmd_detect, "demo": cmd_demo}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
