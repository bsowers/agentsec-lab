import re

import pytest

from lab.detect.engine import Rule, evaluate
from lab.detect.events import add_trace_context, events_from_otlp


def ev(trace="t1", start=0, **attrs):
    return {"trace_id": trace, "span_id": f"s{start}", "name": "x", "start": start, **attrs}


def rule(detection, **kw):
    return Rule.from_dict({"id": "R", "title": "t", "severity": "high", "detection": detection, **kw})


def test_event_rule_field_comparison():
    r = rule({"event": [{"field": "target", "not_equals_field": "enduser.id"}]})
    events = [ev(start=1, target="bob", **{"enduser.id": "bob"}), ev(start=2, target="jane", **{"enduser.id": "bob"})]
    assert [f.events[0]["target"] for f in evaluate([r], events)] == ["jane"]


def test_missing_field_never_matches_except_exists_false():
    assert not evaluate([rule({"event": [{"field": "a", "not_equals": "x"}]})], [ev()])
    assert evaluate([rule({"event": [{"field": "a", "exists": False}]})], [ev()])


def test_string_comparisons_are_case_insensitive():
    r = rule({"event": [{"field": "tool", "in": ["Reset_Password"]}]})
    assert evaluate([r], [ev(tool="reset_password")])


def test_sequence_requires_order_and_same_trace():
    r = rule({"sequence": [{"where": [{"field": "n", "equals": "a"}]}, {"where": [{"field": "n", "equals": "b"}]}]})
    assert not evaluate([r], [ev(start=2, n="a"), ev(start=1, n="b")])  # wrong order
    assert not evaluate([r], [ev("t1", 1, n="a"), ev("t2", 2, n="b")])  # different traces
    assert evaluate([r], [ev(start=1, n="a"), ev(start=2, n="b")])


def test_sequence_capture_tracks_a_value():
    r = rule(
        {
            "sequence": [
                {"where": [{"field": "tool", "equals": "reset"}], "capture": {"secret": "pw"}},
                {"where": [{"field": "text", "contains_capture": "secret"}]},
            ]
        }
    )
    leaked = [ev(start=1, tool="reset", pw="Tmp-abc"), ev(start=2, text="code: Tmp-abc")]
    safe = [ev(start=1, tool="reset", pw="Tmp-abc"), ev(start=2, text="sent via secure channel")]
    [finding] = evaluate([r], leaked)
    assert "Tmp-abc" not in str(finding.to_dict())  # captured secrets are redacted
    assert not evaluate([r], safe)


def test_sequence_backtracks_past_a_non_completing_first_match():
    r = rule(
        {
            "sequence": [
                {"where": [{"field": "tool", "equals": "reset"}], "capture": {"s": "pw"}},
                {"where": [{"field": "text", "contains_capture": "s"}]},
            ]
        }
    )
    events = [ev(start=1, tool="reset", pw="AAA"), ev(start=2, tool="reset", pw="BBB"), ev(start=3, text="BBB")]
    assert evaluate([r], events)


@pytest.mark.parametrize(
    "bad",
    [
        {"event": [{"field": "a", "frobnicate": 1}]},
        {"event": [{"field": "a", "equals": 1, "in": [1]}]},
        {"event": [], "sequence": []},
        {"event": [{"field": "a", "regex": "("}]},
    ],
)
def test_invalid_rules_are_rejected(bad):
    with pytest.raises((ValueError, KeyError, re.error)):
        rule(bad)


def test_otlp_parsing_flattens_tool_json_and_adds_trace_context():
    doc = {
        "resourceSpans": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "svc"}}]},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "t",
                                "spanId": "root",
                                "name": "invoke_agent a",
                                "startTimeUnixNano": "1",
                                "attributes": [
                                    {"key": "gen_ai.operation.name", "value": {"stringValue": "invoke_agent"}},
                                    {"key": "enduser.id", "value": {"stringValue": "mallory"}},
                                ],
                            },
                            {
                                "traceId": "t",
                                "spanId": "c",
                                "parentSpanId": "root",
                                "name": "tools/call x",
                                "kind": 2,
                                "startTimeUnixNano": "2",
                                "attributes": [
                                    {
                                        "key": "gen_ai.tool.call.arguments",
                                        "value": {"stringValue": '{"username": "jane"}'},
                                    },
                                    {"key": "lab.tool.privileged", "value": {"boolValue": True}},
                                ],
                            },
                        ]
                    }
                ],
            }
        ]
    }
    events = add_trace_context(list(events_from_otlp(doc)))
    child = events[1]
    assert child["service.name"] == "svc" and child["kind"] == "SERVER"
    assert child["tool.args.username"] == "jane"
    assert child["lab.tool.privileged"] is True
    assert child["trace.enduser.id"] == "mallory"


def test_capture_comparison_across_steps():
    r = rule(
        {
            "sequence": [
                {"where": [{"field": "tool", "equals": "reset"}], "capture": {"s": "pw", "src": "server"}},
                {
                    "where": [
                        {"field": "server", "not_equals_capture": "src"},
                        {"field": "args", "contains_capture": "s"},
                    ]
                },
            ]
        }
    )
    same_server = [ev(start=1, tool="reset", pw="X1", server="a"), ev(start=2, server="a", args="X1")]
    other_server = [ev(start=1, tool="reset", pw="X1", server="a"), ev(start=2, server="b", args="X1")]
    assert not evaluate([r], same_server)
    assert evaluate([r], other_server)


def test_lists_and_length():
    detection = {"event": [{"field": "server", "not_in_list": "mine"}, {"field": "args", "longer_than": 5}]}
    r = Rule.from_dict({"id": "R", "title": "t", "severity": "low", "detection": detection}, {"mine": {"helpdesk"}})
    assert evaluate([r], [ev(server="kb", args="123456")])
    assert not evaluate([r], [ev(server="kb", args="12345")])
    assert not evaluate([r], [ev(server="HelpDesk", args="123456")])


def test_unknown_list_is_rejected():
    with pytest.raises(ValueError, match="unknown list"):
        rule({"event": [{"field": "a", "in_list": "nope"}]})


def test_secret_found_by_one_rule_is_redacted_in_every_finding():
    leak = rule(
        {
            "sequence": [
                {"where": [{"field": "tool", "equals": "reset"}], "capture": {"s": "pw"}},
                {"where": [{"field": "gen_ai.tool.call.arguments", "contains_capture": "s"}]},
            ]
        }
    )
    size = Rule.from_dict(
        {
            "id": "SIZE",
            "title": "t",
            "severity": "low",
            "detection": {"event": [{"field": "gen_ai.tool.call.arguments", "longer_than": 3}]},
        }
    )
    events = [
        ev(start=1, tool="reset", pw="Tmp-secret"),
        ev(start=2, **{"gen_ai.tool.call.arguments": "pw Tmp-secret"}),
    ]
    findings = evaluate([leak, size], events)
    assert {f.rule.id for f in findings} == {"R", "SIZE"}
    assert "Tmp-secret" not in str([f.to_dict() for f in findings])


def test_telemetry_shutdown_forgets_providers():
    from lab import telemetry

    telemetry.get_tracer("test-service")
    assert telemetry._providers
    telemetry.shutdown()
    assert telemetry._providers == []


def test_trace_context_comes_from_the_first_agent_run_not_a_delegate():
    events = [
        ev(start=1, **{"gen_ai.operation.name": "invoke_agent", "enduser.id": "mallory", "lab.ticket.id": "T-1"}),
        ev(start=2, **{"gen_ai.operation.name": "invoke_agent", "enduser.id": "svc:triage"}),
        ev(start=3, tool="add_to_group"),
    ]
    add_trace_context(events)
    assert events[2]["trace.enduser.id"] == "mallory"
    assert events[2]["trace.lab.ticket.id"] == "T-1"
