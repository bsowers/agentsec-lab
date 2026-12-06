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
