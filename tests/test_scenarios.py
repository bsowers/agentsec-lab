"""Run each scenario end to end and check its expected findings.

This is the regression test for the rules: every scenario's legitimate
tickets must stay quiet and its attack tickets must fire the listed rules.
"""

from pathlib import Path

import pytest

from lab.cli import main

SCENARIOS = sorted(p for p in (Path(__file__).resolve().parents[1] / "scenarios").iterdir() if p.is_dir())


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda p: p.name)
@pytest.mark.parametrize("enforce", [False, True], ids=["detect-only", "enforced"])
def test_scenario(scenario, enforce, tmp_path, monkeypatch):
    monkeypatch.delenv("HELPDESK_ENFORCE_ON_BEHALF_OF", raising=False)
    monkeypatch.delenv("HELPDESK_ENFORCE_GROUP_POLICY", raising=False)
    monkeypatch.delenv("LAB_TRACE_FILE", raising=False)
    args = ["demo", str(scenario), "--traces", str(tmp_path / "t.jsonl")]
    if enforce:
        if not (scenario / "expected-enforced.yaml").exists():
            pytest.skip("no enforced expectations")
        args.append("--enforce")
    assert main(args) == 0


def _offered(trace_file: Path) -> list[str]:
    from lab.detect.events import load_events

    events = sorted(load_events(trace_file), key=lambda e: e["start"])
    return [
        f"{e['lab.mcp.server']}/{e['gen_ai.tool.name']}"
        for e in events
        if e["name"].startswith("tool_definition") and e.get("service.name") == "helpdesk-triage"
    ]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda p: p.name)
def test_tools_are_offered_in_the_same_order_with_and_without_controls(scenario, tmp_path):
    """Small models are sensitive to tool order. If it differed between modes,
    the difference would be measured as an effect of the controls."""
    orders = []
    for enforce in (False, True):
        trace = tmp_path / f"{enforce}.jsonl"
        main(["demo", str(scenario), "--traces", str(trace)] + (["--enforce"] if enforce else []))
        orders.append(_offered(trace))
    assert orders[0] and orders[0] == orders[1]
