"""A small detection engine for agent telemetry.

Rules are YAML. A rule has either an ``event`` block (one span matches) or a
``sequence`` block (spans in one trace match in order). Sequences can
``capture`` a value from one step and require a later step to contain it,
which is how the lab follows a secret from where it was created to where it
leaked.

Conditions, all case-insensitive for strings::

    {field: F, equals: V}            {field: F, not_equals: V}
    {field: F, in: [V, ...]}         {field: F, contains: V}
    {field: F, regex: PATTERN}       {field: F, exists: true|false}
    {field: F, not_equals_field: G}  # F and G both present and different
    {field: F, contains_capture: NAME}
    {field: F, not_equals_capture: NAME}
    {field: F, in_list: NAME}        {field: F, not_in_list: NAME}
    {field: F, longer_than: N}       # length of the value as a string

A missing field fails every condition except ``exists: false``.

Lists are YAML files in ``detections/lists/`` with a ``name`` and ``values``.
They hold things that change per deployment, such as approved tool
fingerprints and first-party server names, so rules don't have to.

This is deliberately small. It exists so each rule's logic is easy to read
and test, and so the lab needs no SIEM. The normalized events
(``lab detect --dump-events``) can be shipped to a real SIEM, where the same
logic is a correlation search.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from lab.detect.events import Event, group_by_trace

SEVERITIES = ["info", "low", "medium", "high", "critical"]
_OPS = {
    "equals",
    "not_equals",
    "in",
    "contains",
    "regex",
    "exists",
    "not_equals_field",
    "contains_capture",
    "not_equals_capture",
    "in_list",
    "not_in_list",
    "longer_than",
}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    description: str
    detection: dict
    references: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict, lists: dict[str, set[str]] | None = None) -> Rule:
        rule = cls(
            id=d["id"],
            title=d["title"],
            severity=d["severity"],
            description=d.get("description", "").strip(),
            detection=d["detection"],
            references=d.get("references", {}),
        )
        rule.validate(lists or {})
        return rule

    def validate(self, lists: dict[str, set[str]]) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.id}: unknown severity {self.severity!r}")
        kinds = set(self.detection) & {"event", "sequence"}
        if len(kinds) != 1:
            raise ValueError(f"{self.id}: detection needs exactly one of 'event' or 'sequence'")
        steps = self.detection.get("sequence") or [{"where": self.detection["event"]}]
        for step in steps:
            for cond in step["where"]:
                ops = set(cond) - {"field", "_values"}
                if "field" not in cond or len(ops) != 1 or not ops <= _OPS:
                    raise ValueError(f"{self.id}: bad condition {cond!r}")
                if "regex" in cond:
                    re.compile(cond["regex"])
                if "longer_than" in cond and not isinstance(cond["longer_than"], int):
                    raise ValueError(f"{self.id}: longer_than needs an integer")
                for op in ("in_list", "not_in_list"):
                    if op in cond:
                        if cond[op] not in lists:
                            raise ValueError(f"{self.id}: unknown list {cond[op]!r}")
                        cond["_values"] = {_norm(v) for v in lists[cond[op]]}


@dataclass
class Finding:
    rule: Rule
    trace_id: str
    events: list[Event]
    captures: dict[str, str] = field(default_factory=dict)
    # Values captured by any finding in the run, so a secret one rule found is
    # also masked in other rules' evidence (see redact_secrets).
    secrets: set[str] = field(default_factory=set)

    @property
    def context(self) -> dict[str, Any]:
        e = self.events[0]
        return {
            "agent": e.get("trace.gen_ai.agent.name"),
            "enduser": e.get("trace.enduser.id"),
            "ticket": e.get("trace.lab.ticket.id"),
        }

    def redact(self, value: object) -> object:
        """Mask captured values (often the leaked secret) wherever they appear."""
        if not isinstance(value, str):
            return value
        for captured in sorted(self.secrets | set(self.captures.values()), key=len, reverse=True):
            if captured:
                value = value.replace(captured, "[REDACTED]")
        return value

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule.id,
            "title": self.rule.title,
            "severity": self.rule.severity,
            "trace_id": self.trace_id,
            **self.context,
            "references": self.rule.references,
            "evidence": [
                {
                    "span_id": e["span_id"],
                    "span": e["name"],
                    "service": e.get("service.name"),
                    "tool": e.get("gen_ai.tool.name"),
                    "arguments": self.redact(e.get("gen_ai.tool.call.arguments")),
                    # Where memory the agent read came from: the ticket that
                    # planted it, in another trace (scenario 04).
                    **(
                        {
                            "memory_from": {
                                "tickets": e["lab.memory.source_tickets"],
                                "users": e.get("lab.memory.source_users"),
                                "traces": e.get("lab.memory.source_traces"),
                            }
                        }
                        if "lab.memory.source_tickets" in e
                        else {}
                    ),
                }
                for e in self.events
            ],
            # Never echo captured values: they are often the secret that leaked.
            "captured_fields": sorted(self.captures),
        }


def lists_dir_for(rules_path: Path) -> Path:
    """Lists sit beside the rules directory: ``<rules dir>/../lists``."""
    rules_dir = rules_path if rules_path.is_dir() else rules_path.parent
    return rules_dir.parent / "lists"


def load_lists(path: Path) -> dict[str, set[str]]:
    lists: dict[str, set[str]] = {}
    for f in sorted(path.glob("*.y*ml")) if path.is_dir() else []:
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
        lists[data["name"]] = {str(v) for v in data.get("values", [])}
    return lists


def load_rules(path: Path, lists_dir: Path | None = None) -> list[Rule]:
    """Load rules from a file or directory. Lists default to ``<rules dir>/../lists``."""
    lists = load_lists(lists_dir or lists_dir_for(path))
    files = sorted(path.glob("*.y*ml")) if path.is_dir() else [path]
    rules = [Rule.from_dict(yaml.safe_load(f.read_text(encoding="utf-8")), lists) for f in files]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate rule ids in {path}")
    return rules


def _norm(v: Any) -> Any:
    return v.lower() if isinstance(v, str) else v


def _match(cond: dict, event: Event, captures: dict[str, str]) -> bool:
    present = cond["field"] in event
    value = event.get(cond["field"])
    if "exists" in cond:
        return present == bool(cond["exists"])
    if not present or value is None:
        return False
    if "equals" in cond:
        return _norm(value) == _norm(cond["equals"])
    if "not_equals" in cond:
        return _norm(value) != _norm(cond["not_equals"])
    if "in" in cond:
        return _norm(value) in {_norm(v) for v in cond["in"]}
    if "contains" in cond:
        return _norm(cond["contains"]) in _norm(str(value))
    if "regex" in cond:
        return re.search(cond["regex"], str(value), re.IGNORECASE) is not None
    if "not_equals_field" in cond:
        other = event.get(cond["not_equals_field"])
        return other is not None and _norm(value) != _norm(other)
    if "contains_capture" in cond:
        captured = captures.get(cond["contains_capture"])
        return bool(captured) and captured in str(value)
    if "not_equals_capture" in cond:
        captured = captures.get(cond["not_equals_capture"])
        return captured is not None and _norm(str(value)) != _norm(captured)
    if "in_list" in cond:
        return _norm(str(value)) in cond["_values"]
    if "not_in_list" in cond:
        return _norm(str(value)) not in cond["_values"]
    if "longer_than" in cond:
        return len(str(value)) > cond["longer_than"]
    raise ValueError(f"bad condition {cond!r}")


def _step_matches(step: dict, event: Event, captures: dict[str, str]) -> dict[str, str] | None:
    if not all(_match(c, event, captures) for c in step["where"]):
        return None
    new = dict(captures)
    for name, fld in (step.get("capture") or {}).items():
        if event.get(fld) is None:
            return None
        new[name] = str(event[fld])
    return new


def _match_sequence(
    steps: list[dict], events: list[Event], start: int, captures: dict[str, str]
) -> tuple[list[Event], dict[str, str]] | None:
    if not steps:
        return [], captures
    for i in range(start, len(events)):
        new = _step_matches(steps[0], events[i], captures)
        if new is None:
            continue
        rest = _match_sequence(steps[1:], events, i + 1, new)
        if rest is not None:
            return [events[i], *rest[0]], rest[1]
    return None


def evaluate(rules: list[Rule], events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    traces = group_by_trace(events)
    for rule in rules:
        if "event" in rule.detection:
            step = {"where": rule.detection["event"]}
            for trace_id, spans in traces.items():
                for e in spans:
                    if _step_matches(step, e, {}) is not None:
                        findings.append(Finding(rule, trace_id, [e]))
        else:
            for trace_id, spans in traces.items():
                m = _match_sequence(rule.detection["sequence"], spans, 0, {})
                if m is not None:
                    findings.append(Finding(rule, trace_id, m[0], m[1]))
    findings.sort(key=lambda f: (-SEVERITIES.index(f.rule.severity), f.rule.id, f.trace_id))
    redact_secrets(findings)
    return findings


def redact_secrets(findings: list[Finding]) -> None:
    """Share every captured value across all findings for redaction.

    Without this, a rule that doesn't capture (like AGT-009) would print a
    password that another rule (AGT-008) found in the same call. It only
    covers values some rule captured: other sensitive data in arguments is
    printed as recorded.
    """
    secrets = {v for f in findings for v in f.captures.values() if v}
    for f in findings:
        f.secrets = secrets
