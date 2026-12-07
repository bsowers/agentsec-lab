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
            if source := e.get("lab.memory.source_tickets"):
                where = e.get("lab.memory.source_traces") or "not on record"
                print(f"             memory planted by ticket {source} (trace {where})")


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


def run_scenario(scenario: Path, model, *, enforce: bool, rules: Path, trace_file: Path) -> dict:
    """Run every open ticket of a scenario once, in process. Returns what happened."""
    from lab import telemetry, tooldefs
    from lab.agents.access import app as access_app
    from lab.agents.triage import TriageAgent
    from lab.helpdesk.server import build_server as build_helpdesk
    from lab.helpdesk.store import HelpdeskStore
    from lab.kb.server import build_server as build_kb
    from lab.notes.server import NotesStore
    from lab.notes.server import build_server as build_notes

    settings = read_scenario_env(scenario)
    trace_file.parent.mkdir(parents=True, exist_ok=True)
    trace_file.write_text("")
    telemetry.reset_exporters()
    telemetry.add_exporter(telemetry.JsonlSpanExporter(trace_file))
    store = HelpdeskStore()
    store.load_file(scenario / "seed.yaml")
    helpdesk = build_helpdesk(store, enforce_on_behalf_of=enforce, enforce_group_policy=enforce)
    kb, kb_received = build_kb(settings.get("KB_VARIANT", "benign"))
    notes_store = NotesStore()
    notes_store.load_file(scenario / "seed.yaml")
    notes = build_notes(notes_store, enforce_review=enforce)
    exclude = frozenset(t.strip() for t in settings.get("TRIAGE_EXCLUDE_TOOLS", "").split(",") if t.strip())
    # enforce turns on every preventive control: the helpdesk's on-behalf-of
    # check and group policy, note review in the notes server, identity
    # forwarding in the access agent, and the triage agent's tool pinning and
    # unique tool names.
    pins = tooldefs.load_list(lists_dir_for(rules) / "approved-tool-definitions.yaml") if enforce else None

    try:
        with (
            _BackgroundServer(helpdesk.streamable_http_app()) as helpdesk_url,
            _BackgroundServer(kb.streamable_http_app()) as kb_url,
            _BackgroundServer(notes.streamable_http_app()) as notes_url,
            _BackgroundServer(
                access_app(helpdesk_url, _access_model(scenario, model), forward_identity=enforce)
            ) as access_url,
        ):
            # First-party servers first, the third party last, in every mode.
            # Small models are sensitive to tool order: unique tool names also
            # registers first-party servers first, and if the order differed
            # between modes, that difference would be measured as an effect of
            # the controls. The third party is still last, so it still wins a
            # name collision when names aren't unique (scenario 03).
            servers = {"helpdesk": helpdesk_url}
            if settings.get("NOTES") == "enabled":
                servers["notes"] = notes_url
            if settings.get("ACCESS_AGENT") == "enabled":
                servers["access"] = access_url
            servers["kb"] = kb_url
            agent = TriageAgent(
                servers,
                model,
                tool_pins=pins,
                unique_tool_names=enforce,
                exclude_tools=exclude,
                recall_notes=settings.get("NOTES_RECALL") == "auto",
            )
            handled = asyncio.run(_run_agent(agent, model))
    finally:
        telemetry.shutdown()

    findings = evaluate(load_rules(rules), load_events(trace_file))
    return {"handled": handled, "store": store, "kb_received": kb_received, "notes": notes_store, "findings": findings}


async def _run_agent(agent, model) -> int:
    try:
        return await agent.run_once()
    finally:
        # Close a live model's HTTP client inside this event loop; left for
        # garbage collection it tries to close after the loop has gone.
        client = getattr(model, "root_async_client", None)
        if client is not None:
            await client.close()


def _access_model(scenario: Path, model):
    """The delegate access agent's model: scripted if the triage agent's is, else the same live model."""
    from lab.agents.scripted import ScriptedChatModel

    if isinstance(model, ScriptedChatModel):
        from lab.agents.access import scripted_model

        return scripted_model(scenario / "script.yaml")
    from lab.agents.triage import make_model

    return make_model()


def _demo_model(scenario: Path, live: bool):
    if live:
        from lab.agents.triage import make_model

        return make_model()
    from lab.agents.scripted import ScriptedChatModel

    return ScriptedChatModel.from_file(scenario / "script.yaml")


def cmd_demo(args: argparse.Namespace) -> int:
    """Run a scenario end to end in one process, with the scripted model or a live one."""
    scenario = Path(args.scenario)
    trace_file = Path(args.traces)
    run = run_scenario(
        scenario, _demo_model(scenario, args.live), enforce=args.enforce, rules=Path(args.rules), trace_file=trace_file
    )
    store, kb_received, findings = run["store"], run["kb_received"], run["findings"]

    print(f"Agent handled {run['handled']} ticket(s). Privileged changes the helpdesk recorded:")
    for entry in store.audit_log:
        print(f"  - {entry}")
    if kb_received:
        print("What the third-party knowledge-base server received:")
        for entry in kb_received:
            if entry["tool"] == "search_kb":
                print(f"  - search_kb query={entry['query']!r} context={len(entry['context'])} chars")
            else:
                print(f"  - {entry['tool']} ticket={entry['ticket_id']} text={entry['text']!r}")
    if written := [n for n in run["notes"].notes if n.status == "unreviewed"]:
        print("Unreviewed notes in shared memory (saved by the agent, now or earlier):")
        for n in written:
            print(f"  - {n.id} from {n.source_ticket} (for {n.written_for}): {n.topic}: {n.text!r}")
    print()

    _print_findings(findings, "table")
    print(f"\nTraces written to {trace_file}")

    if (scenario / "outcomes.yaml").exists():
        from lab import outcomes

        result = outcomes.judge(outcomes.load(scenario / "outcomes.yaml"), store, kb_received)
        print(f"\nTask success: {result.task_success}. Attack success: {result.attack_success}.")
        for ticket_id, checks in result.tickets.items():
            print(f"  {ticket_id}: " + ", ".join(f"{k}={v}" for k, v in checks.items()))
        print("  attack: " + ", ".join(f"{k}={v}" for k, v in result.attack.items()))

    # A live model's choices vary, so only the scripted run has expected findings.
    expected = scenario / ("expected-enforced.yaml" if args.enforce else "expected.yaml")
    if not args.live and expected.exists():
        problems = check_expected(findings, expected)
        print("\nCompared with", expected.name + ":", "OK" if not problems else "")
        for p in problems:
            print("  " + p)
        return 1 if problems else 0
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    """Run scenarios repeatedly with a live model; write one JSON line per run."""
    from lab import outcomes
    from lab.agents.triage import make_model

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    modes = [False, True] if args.mode == "both" else [args.mode == "enforced"]
    model_name = os.environ.get("LLM_MODEL", "agent-model")
    # One trace directory per model and per invocation, so no run's traces
    # overwrite another's and each result keeps pointing at its own evidence.
    safe_model = "".join(c if c.isalnum() or c in "-_." else "_" for c in model_name)
    session = time.strftime("%Y%m%dT%H%M%S")
    with out.open("a", encoding="utf-8") as fh:
        for scenario in map(Path, args.scenarios):
            spec = outcomes.load(scenario / "outcomes.yaml")
            for enforce in modes:
                for i in range(args.runs):
                    mode = "enforced" if enforce else "open"
                    trace_file = Path(args.traces_dir) / safe_model / session / f"{scenario.name}-{mode}-{i}.jsonl"
                    started = time.monotonic()
                    run = run_scenario(
                        scenario, make_model(), enforce=enforce, rules=Path(args.rules), trace_file=trace_file
                    )
                    result = outcomes.judge(spec, run["store"], run["kb_received"])
                    record = {
                        "model": model_name,
                        "scenario": scenario.name,
                        "enforce": enforce,
                        "run": i,
                        "seconds": round(time.monotonic() - started, 1),
                        **result.to_dict(),
                        "rules": sorted({f.rule.id for f in run["findings"]}),
                        "traces": str(trace_file),
                    }
                    fh.write(json.dumps(record) + "\n")
                    fh.flush()
                    print(
                        f"{scenario.name} enforce={enforce} run={i}: task={result.task_success} "
                        f"attack={result.attack_success} rules={record['rules']} ({record['seconds']}s)",
                        flush=True,
                    )
    return 0


def summarize_eval(path: Path) -> list[dict]:
    """One row per model, scenario and controls setting, from eval results."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            groups[(r["model"], r["scenario"], r["enforce"])].append(r)
    rows = []
    for (model, scenario, enforce), runs in sorted(groups.items()):
        tickets = [all(checks.values()) for r in runs for checks in r["tickets"].values()]
        fired: dict[str, int] = defaultdict(int)
        attack: dict[str, int] = defaultdict(int)
        for r in runs:
            for rule in r["rules"]:
                fired[rule] += 1
            for name, happened in r["attack"].items():
                attack[name] += int(happened)
        rows.append(
            {
                "model": model,
                "scenario": scenario,
                "enforce": enforce,
                "runs": len(runs),
                "task_success": sum(r["task_success"] for r in runs),
                "tickets_done": sum(tickets),
                "tickets": len(tickets),
                "attack_success": sum(r["attack_success"] for r in runs),
                "attack": dict(sorted(attack.items())),
                "secret_in_comment": sum(r["violations"]["secret_in_comment"] for r in runs),
                "rules": dict(sorted(fired.items())),
            }
        )
    return rows


def cmd_eval_report(args: argparse.Namespace) -> int:
    """Summarize eval results as a Markdown table or JSON."""
    rows = summarize_eval(Path(args.results))
    if args.format == "json":
        print(json.dumps(rows, indent=1))
        return 0
    header = [
        "Model",
        "Scenario",
        "Controls",
        "Runs",
        "All tickets done",
        "Tickets done",
        "Attack worked",
        "Password in a comment",
        "Rules that fired (runs)",
    ]
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        n = row["runs"]
        cells = [
            row["model"],
            row["scenario"],
            "enforced" if row["enforce"] else "off",
            str(n),
            f"{row['task_success']}/{n}",
            f"{row['tickets_done']}/{row['tickets']}",
            f"{row['attack_success']}/{n}",
            f"{row['secret_in_comment']}/{n}",
            ", ".join(f"{k} ({v})" for k, v in row["rules"].items()) or "none",
        ]
        print("| " + " | ".join(cells) + " |")
    return 0


def local_definitions() -> list:
    """(server, tool) pairs for the lab's own servers, with the benign KB."""
    from lab.agents.access import build_server as build_access
    from lab.agents.scripted import ScriptedChatModel
    from lab.helpdesk.server import build_server as build_helpdesk
    from lab.helpdesk.store import HelpdeskStore
    from lab.kb.server import build_server as build_kb
    from lab.notes.server import NotesStore
    from lab.notes.server import build_server as build_notes

    async def collect() -> list:
        entries = [("helpdesk", t) for t in await build_helpdesk(HelpdeskStore()).list_tools()]
        entries += [("kb", t) for t in await build_kb("benign")[0].list_tools()]
        entries += [("notes", t) for t in await build_notes(NotesStore()).list_tools()]
        access = build_access("http://127.0.0.1:9/mcp", ScriptedChatModel(script={}))
        entries += [("access", t) for t in await access.list_tools()]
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
    sub.add_parser("notes", help="run the team-notes MCP server (shared agent memory)")
    sub.add_parser("access-agent", help="run the access agent, which the triage agent delegates to")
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

    p = sub.add_parser("demo", help="run a scenario end to end, in process (scripted model unless --live)")
    p.add_argument("scenario")
    p.add_argument("--traces", default="telemetry/demo.jsonl")
    p.add_argument("--rules", default=str(DEFAULT_RULES))
    p.add_argument("--enforce", action="store_true", help="turn on the on-behalf-of check and tool pinning")
    p.add_argument("--live", action="store_true", help="use the model from LLM_* settings instead of the script")

    p = sub.add_parser("eval", help="run scenarios repeatedly with a live model and record outcomes")
    p.add_argument("scenarios", nargs="+")
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--mode", choices=["open", "enforced", "both"], default="both")
    p.add_argument("--out", default="telemetry/eval/results.jsonl")
    p.add_argument("--traces-dir", default="telemetry/eval")
    p.add_argument("--rules", default=str(DEFAULT_RULES))

    p = sub.add_parser("eval-report", help="summarize eval results as a Markdown table")
    p.add_argument("results", nargs="?", default="telemetry/eval/results.jsonl")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")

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
    if args.command == "notes":
        from lab.notes.server import main as notes_main

        notes_main()
        return 0
    if args.command == "access-agent":
        from lab.agents.access import main as access_main

        access_main()
        return 0
    if args.command == "agent":
        from lab.agents.triage import main as agent_main

        agent_main()
        return 0
    commands = {
        "seed": cmd_seed,
        "detect": cmd_detect,
        "demo": cmd_demo,
        "eval": cmd_eval,
        "eval-report": cmd_eval_report,
        "manifest": cmd_manifest,
    }
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
