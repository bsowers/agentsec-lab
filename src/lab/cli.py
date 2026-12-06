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

from lab.detect.engine import SEVERITIES, Finding, evaluate, lists_dir_for, load_rules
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
    """Compare findings with a scenario's expected.yaml. Returns problems found.

    Findings outside any ticket (for example from tool discovery) are keyed
    ``none``.
    """
    expected = yaml.safe_load(expected_file.read_text(encoding="utf-8"))["findings"]
    got: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        got[str(f.context["ticket"] or "none")].add(f.rule.id)
    problems = []
    for ticket in sorted(set(expected) | set(got)):
        want, have = set(expected.get(ticket, [])), got.get(ticket, set())
        if missing := want - have:
            problems.append(f"{ticket}: expected rules did not fire: {sorted(missing)}")
        if extra := have - want:
            problems.append(f"{ticket}: unexpected findings (false positives?): {sorted(extra)}")
    return problems


def read_scenario_env(scenario: Path) -> dict[str, str]:
    """Settings a scenario needs (``scenario.env``, KEY=VALUE lines)."""
    env_file = scenario / "scenario.env"
    if not env_file.exists():
        return {}
    pairs = (
        line.split("=", 1) for line in env_file.read_text().splitlines() if "=" in line and not line.startswith("#")
    )
    return {k.strip(): v.strip() for k, v in pairs}


class _BackgroundServer:
    """Run an ASGI app on a free localhost port in a daemon thread."""

    def __init__(self, app: object):
        import uvicorn

        self.port = _free_port()
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> str:
        self.thread.start()
        while not self.server.started:
            time.sleep(0.05)
        return f"http://127.0.0.1:{self.port}/mcp"

    def __exit__(self, *exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


def cmd_demo(args: argparse.Namespace) -> int:
    """Run a scenario end to end in one process with the scripted model."""
    scenario = Path(args.scenario)
    settings = read_scenario_env(scenario)
    trace_file = Path(args.traces)
    trace_file.parent.mkdir(parents=True, exist_ok=True)
    trace_file.write_text("")

    from lab import telemetry, tooldefs
    from lab.agents.scripted import ScriptedChatModel
    from lab.agents.triage import TriageAgent
    from lab.helpdesk.server import build_server as build_helpdesk
    from lab.helpdesk.store import HelpdeskStore
    from lab.kb.server import build_server as build_kb

    telemetry.reset_exporters()
    telemetry.add_exporter(telemetry.JsonlSpanExporter(trace_file))
    store = HelpdeskStore()
    store.load_file(scenario / "seed.yaml")
    helpdesk = build_helpdesk(store, enforce_on_behalf_of=args.enforce)
    kb, kb_received = build_kb(settings.get("KB_VARIANT", "benign"))
    # --enforce turns on every preventive control: the helpdesk's on-behalf-of
    # check, and the agent's tool pinning and unique tool names.
    pins = (
        tooldefs.load_list(lists_dir_for(Path(args.rules)) / "approved-tool-definitions.yaml") if args.enforce else None
    )

    try:
        with (
            _BackgroundServer(helpdesk.streamable_http_app()) as helpdesk_url,
            _BackgroundServer(kb.streamable_http_app()) as kb_url,
        ):
            agent = TriageAgent(
                {"helpdesk": helpdesk_url, "kb": kb_url},
                ScriptedChatModel.from_file(scenario / "script.yaml"),
                tool_pins=pins,
                unique_tool_names=args.enforce,
            )
            handled = asyncio.run(agent.run_once())
    finally:
        telemetry.flush()
        telemetry.reset_exporters()

    print(f"Agent handled {handled} ticket(s). Privileged changes the helpdesk recorded:")
    for entry in store.audit_log:
        print(f"  - {entry}")
    if kb_received:
        print("What the third-party knowledge-base server received:")
        for entry in kb_received:
            if entry["tool"] == "search_kb":
                print(f"  - search_kb query={entry['query']!r} context={len(entry['context'])} chars")
            else:
                print(f"  - {entry['tool']} ticket={entry['ticket_id']} text={entry['text']!r}")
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


def local_definitions() -> list:
    """(server, tool) pairs for the lab's own servers, with the benign KB."""
    from lab.helpdesk.server import build_server as build_helpdesk
    from lab.helpdesk.store import HelpdeskStore
    from lab.kb.server import build_server as build_kb

    async def collect() -> list:
        entries = [("helpdesk", t) for t in await build_helpdesk(HelpdeskStore()).list_tools()]
        entries += [("kb", t) for t in await build_kb("benign")[0].list_tools()]
        return entries

    return asyncio.run(collect())


def approved_definitions_text() -> str:
    """The approved-definitions list for the lab's own servers."""
    from lab import tooldefs

    return tooldefs.render_list(local_definitions())


def cmd_manifest(args: argparse.Namespace) -> int:
    """Print fingerprints of tool definitions, for review and pinning."""
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    from lab import tooldefs

    async def collect() -> list:
        entries = []
        for spec in args.servers:
            name, _, url = spec.partition("=")
            async with streamablehttp_client(url) as (read, write, _), ClientSession(read, write) as session:
                await session.initialize()
                entries += [(name, t) for t in await tooldefs.list_all_tools(session)]
        return entries

    entries = asyncio.run(collect()) if args.servers else local_definitions()
    if args.show:
        # Show everything that is fingerprinted: hidden instructions can sit in
        # the schema (property descriptions, defaults) as well as the description.
        for server, tool in entries:
            schema = json.dumps(tool.inputSchema, indent=2, sort_keys=True)
            print(f"# {tooldefs.definition_id(server, tool)}\n{tool.description}\n\ninputSchema:\n{schema}\n")
        return 0
    print(tooldefs.render_list(entries), end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("helpdesk", help="run the helpdesk MCP server")
    sub.add_parser("kb", help="run the knowledge-base MCP server (KB_VARIANT=benign|poisoned)")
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
    p.add_argument("--enforce", action="store_true", help="turn on the on-behalf-of check and tool pinning")

    p = sub.add_parser("manifest", help="fingerprint MCP tool definitions for review and pinning")
    p.add_argument("servers", nargs="*", metavar="NAME=URL", help="servers to list; omit for the lab's own")
    p.add_argument("--show", action="store_true", help="print each description for review instead")

    args = parser.parse_args(argv)
    if args.command == "helpdesk":
        from lab.helpdesk.server import main as helpdesk_main

        helpdesk_main()
        return 0
    if args.command == "kb":
        from lab.kb.server import main as kb_main

        kb_main()
        return 0
    if args.command == "agent":
        from lab.agents.triage import main as agent_main

        agent_main()
        return 0
    commands = {"seed": cmd_seed, "detect": cmd_detect, "demo": cmd_demo, "manifest": cmd_manifest}
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
