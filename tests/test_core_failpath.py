"""The deny-path detector and the top-level three-category composition."""

from __future__ import annotations

import pytest

from security_verdict_discipline.core.errors import ParseError
from security_verdict_discipline.core.failpath import analyze, deny_map, evaluate
from security_verdict_discipline.core.model import (
    VERDICT_RETURN_DISCARDED,
    VERDICT_SINK_ON_DENY,
    VERDICT_STORED_NOT_BRANCHED,
    parse_handler,
)

PRED, SINK = 0x1000, 0x2000


def _discarded_handler():
    return {"sites": [{"kind": "predicate", "addr": PRED, "family": "access-check", "label": "SeAccessCheck",
                       "return_used": False, "return_branched": False}]}


def _stored_handler():
    return {"sites": [{"kind": "predicate", "addr": PRED, "family": "token-query", "label": "GetTokenInformation",
                       "return_used": True, "return_branched": False}]}


def _sink_on_deny_handler():
    return {
        "sites": [
            {"kind": "predicate", "addr": PRED, "family": "access-check", "label": "SeAccessCheck",
             "return_used": True, "return_branched": True},
            {"kind": "sink", "addr": SINK, "label": "NtCreateFile"},
        ],
        "dominance": [[PRED, SINK]],
        "deny_reach": [{"predicate": PRED, "reaches": [SINK]}],
    }


# --------------------------------------------------------------------------- deny_map


def test_deny_map_unions_duplicate_predicates():
    handler = parse_handler(
        {"deny_reach": [{"predicate": PRED, "reaches": [0x10]}, {"predicate": PRED, "reaches": [0x20]}]}
    )
    mapping = deny_map(handler)
    assert mapping[PRED] == frozenset({0x10, 0x20})


# --------------------------------------------------------------------------- the three detectors


def test_return_discarded_verdict():
    report = analyze(_discarded_handler())
    assert [row.category for row in report.rows] == [VERDICT_RETURN_DISCARDED]
    assert report.predicate_count == 1 and not report.clean


def test_stored_not_branched_verdict():
    report = analyze(_stored_handler())
    assert [row.category for row in report.rows] == [VERDICT_STORED_NOT_BRANCHED]


def test_sink_on_deny_verdict():
    report = analyze(_sink_on_deny_handler())
    categories = [row.category for row in report.rows]
    assert categories == [VERDICT_SINK_ON_DENY]
    row = report.rows[0]
    assert row.predicate == PRED and row.sink == SINK and row.family == "access-check"
    assert "deny path" in row.message


def test_sink_on_deny_requires_dominance():
    # the sink is deny-reachable but the predicate does not dominate it: no finding
    handler = dict(_sink_on_deny_handler())
    handler["dominance"] = []
    assert analyze(handler).clean is True


def test_sink_on_deny_requires_deny_reach():
    # the predicate dominates the sink but no deny-path fact: no finding
    handler = dict(_sink_on_deny_handler())
    handler["deny_reach"] = []
    assert analyze(handler).clean is True


def test_sink_not_in_deny_set_is_not_flagged():
    handler = dict(_sink_on_deny_handler())
    handler["deny_reach"] = [{"predicate": PRED, "reaches": [0x9999]}]
    assert analyze(handler).clean is True


def test_predicate_dominating_itself_as_sink_is_excluded():
    handler = {
        "sites": [
            {"kind": "predicate", "addr": PRED, "family": "access-check", "return_used": True, "return_branched": True},
            {"kind": "sink", "addr": PRED},
        ],
        "deny_reach": [{"predicate": PRED, "reaches": [PRED]}],
    }
    assert analyze(handler).clean is True


def test_clean_handler_reports_nothing():
    handler = {"sites": [{"kind": "predicate", "addr": PRED, "family": "access-check",
                          "return_used": True, "return_branched": True}]}
    report = analyze(handler)
    assert report.clean is True and report.rows == ()


def test_evaluate_matches_analyze_rows():
    handler = parse_handler(_sink_on_deny_handler())
    assert evaluate(handler) == list(analyze(_sink_on_deny_handler()).rows)


def test_multiple_findings_sorted_high_first():
    handler = {
        "sites": [
            {"kind": "predicate", "addr": 0x100, "family": "access-check", "return_used": False, "return_branched": False},
            {"kind": "predicate", "addr": 0x200, "family": "token-query", "return_used": True, "return_branched": False},
        ]
    }
    report = analyze(handler)
    severities = [row.severity for row in report.rows]
    assert severities == sorted(severities, key=lambda s: ("high", "medium", "low").index(s))
    assert severities[0] == "high"  # the discarded verdict leads


def test_analyze_rejects_malformed():
    with pytest.raises(ParseError):
        analyze({"sites": "broken"})


def test_report_counts():
    report = analyze(_sink_on_deny_handler())
    assert report.predicate_count == 1 and report.sink_count == 1
    assert report.dominance_count == 1 and report.deny_reach_count == 1
