from pathlib import Path

from lab.detect.engine import load_rules

RULES = Path(__file__).resolve().parents[1] / "detections" / "rules"


def test_all_rules_load_and_have_references():
    rules = load_rules(RULES)
    assert rules
    for r in rules:
        assert r.description, r.id
        assert r.references.get("owasp_agentic") or r.references.get("owasp_llm"), r.id


def test_single_rule_file_finds_the_lists_directory():
    [rule] = load_rules(RULES / "AGT-007-unapproved-tool-definition.yml")
    assert rule.id == "AGT-007"
