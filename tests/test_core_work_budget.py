"""The functional work bound: the analysis never runs cubically, OOMs or truncates by arrival.

These tests assert the per-input DoS guarantee by bounded output, counts and raises only,
never by a wall clock (see the engineering-rules test), so they are safe on slow CI runners.
"""

from __future__ import annotations

from security_verdict_discipline.core import failpath, model
from security_verdict_discipline.core.failpath import _collect, _Collector, analyze, evaluate
from security_verdict_discipline.core.model import MAX_ROWS, WorkBudget, parse_handler


# --------------------------------------------------------------------------- WorkBudget


def test_work_budget_spends_then_exhausts():
    budget = WorkBudget(2)
    assert budget.spend() is True and budget.remaining == 1
    assert budget.spend() is False and budget.exhausted is True
    assert budget.spend() is False  # stays exhausted once spent


def test_work_budget_non_positive_limit_starts_exhausted():
    assert WorkBudget(0).exhausted is True
    assert WorkBudget(-5).exhausted is True
    assert WorkBudget(0).spend() is False


def test_work_budget_spends_an_amount_at_once():
    budget = WorkBudget(10)
    assert budget.spend(4) is True and budget.remaining == 6
    assert budget.spend(100) is False and budget.exhausted is True


# --------------------------------------------------------------------------- bounded verdict walk


def _adversarial(count: int) -> dict:
    """``count`` predicate and sink sites in one dominance chain, each predicate branched and
    every one of its dominated sinks deny-reachable: the shape that drives the cubic walk."""
    sites = []
    ordered = []
    addr = 0x1000
    preds = []
    for _ in range(count):
        sites.append({"kind": "predicate", "addr": addr, "family": "access-check",
                      "return_used": True, "return_branched": True})
        preds.append(addr)
        ordered.append(addr)
        addr += 0x10
    sinks = []
    for _ in range(count):
        sites.append({"kind": "sink", "addr": addr})
        sinks.append(addr)
        ordered.append(addr)
        addr += 0x10
    dominance = [[ordered[i], ordered[i + 1]] for i in range(len(ordered) - 1)]
    deny_reach = [{"predicate": p, "reaches": sinks} for p in preds]
    return {"sites": sites, "dominance": dominance, "deny_reach": deny_reach}


def test_collect_stops_and_flags_when_budget_exhausted():
    collector = _collect(parse_handler(_adversarial(40)), WorkBudget(100))
    assert collector.exhausted is True
    assert len(collector.rows) <= MAX_ROWS  # bounded output, no hang


def test_analyze_notes_the_work_budget(monkeypatch):
    monkeypatch.setattr(failpath, "MAX_WORK", 100)
    report = analyze(_adversarial(40))
    assert any("work budget" in note for note in report.truncated)
    assert len(report.rows) <= MAX_ROWS


def test_analyze_completes_on_adversarial_shape_within_real_budget():
    report = analyze(_adversarial(120))
    assert len(report.rows) <= MAX_ROWS
    assert report.predicate_count == 120


def test_report_is_not_clean_when_the_budget_truncates(monkeypatch):
    # A truncated analysis is never 'clean', even with zero rows: a consumer keying on clean to
    # mean 'safe' must not be reassured by an incomplete verdict (the note says it is a lower
    # bound).
    monkeypatch.setattr(failpath, "MAX_WORK", 1)
    report = analyze(_adversarial(40))
    assert report.truncated  # the work budget was exhausted
    assert report.clean is False


# --------------------------------------------------------------------------- severity-aware truncation


def _row(category, message, predicate=0x10, sink=None):
    return model.VerdictRow(
        category=category,
        severity=model.SEVERITY_BY_VERDICT[category],
        message=message,
        predicate=predicate,
        sink=sink,
    )


def test_collector_keeps_high_severity_over_medium_when_full(monkeypatch):
    monkeypatch.setattr(failpath, "MAX_ROWS", 2)
    collector = _Collector()
    collector.offer(_row(model.VERDICT_STORED_NOT_BRANCHED, "m1", 0x10))
    collector.offer(_row(model.VERDICT_STORED_NOT_BRANCHED, "m2", 0x20))
    # the cap is full with two medium rows; a high row must displace one of them
    collector.offer(_row(model.VERDICT_RETURN_DISCARDED, "h1", 0x30))
    rows = collector.finalize()
    assert len(rows) == 2
    assert any(row.severity == "high" for row in rows)
    assert collector.dropped == 1


def test_collector_rejects_equal_severity_when_full(monkeypatch):
    monkeypatch.setattr(failpath, "MAX_ROWS", 1)
    collector = _Collector()
    collector.offer(_row(model.VERDICT_RETURN_DISCARDED, "h1", 0x10))
    collector.offer(_row(model.VERDICT_RETURN_DISCARDED, "h2", 0x20))
    rows = collector.finalize()
    assert len(rows) == 1 and rows[0].message == "h1"  # the first high is kept, the second dropped
    assert collector.dropped == 1


def test_collector_drops_everything_when_cap_is_zero(monkeypatch):
    monkeypatch.setattr(failpath, "MAX_ROWS", 0)
    collector = _Collector()
    collector.offer(_row(model.VERDICT_RETURN_DISCARDED, "h", 0x10))
    assert collector.finalize() == [] and collector.dropped == 1


def test_analyze_reports_dropped_rows(monkeypatch):
    monkeypatch.setattr(failpath, "MAX_ROWS", 1)
    handler = {
        "sites": [
            {"kind": "predicate", "addr": 0x10, "family": "access-check", "return_used": False, "return_branched": False},
            {"kind": "predicate", "addr": 0x20, "family": "access-check", "return_used": False, "return_branched": False},
        ]
    }
    report = analyze(handler)
    assert len(report.rows) == 1
    assert any("verdict rows (at least 2" in note for note in report.truncated)


def test_evaluate_keeps_the_high_finding_when_capped(monkeypatch):
    monkeypatch.setattr(failpath, "MAX_ROWS", 1)
    handler = parse_handler(
        {
            "sites": [
                {"kind": "predicate", "addr": 0x10, "family": "token-query", "return_used": True, "return_branched": False},
                {"kind": "predicate", "addr": 0x20, "family": "access-check", "return_used": False, "return_branched": False},
            ]
        }
    )
    rows = evaluate(handler)
    assert len(rows) == 1 and rows[0].severity == "high"
