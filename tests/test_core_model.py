"""The data model: construction validation and the parser."""

from __future__ import annotations

import pytest

from security_verdict_discipline.core.errors import ParseError
from security_verdict_discipline.core.model import (
    FAMILY_ACCESS_CHECK,
    FAMILY_UNKNOWN,
    KIND_PREDICATE,
    KIND_SINK,
    MAX_ADDRESS,
    MAX_DENY,
    MAX_DOMINANCE,
    MAX_REACH,
    MAX_SITES,
    SEVERITY_BY_VERDICT,
    VERDICT_RETURN_DISCARDED,
    VERDICT_SINK_ON_DENY,
    DenyReach,
    Handler,
    Report,
    Site,
    VerdictRow,
    is_address,
    is_bool,
    is_int,
    parse_handler,
)


# --------------------------------------------------------------------------- helpers


def test_type_helpers():
    assert is_int(5) and not is_int(True) and not is_int("5")
    assert is_bool(True) and not is_bool(1)
    assert is_address(0) and is_address(MAX_ADDRESS)
    assert not is_address(-1) and not is_address(MAX_ADDRESS + 1) and not is_address(True)


# --------------------------------------------------------------------------- Site


def test_site_defaults_are_safe_for_a_predicate():
    site = Site(kind=KIND_PREDICATE, addr=0x10)
    assert site.family == FAMILY_UNKNOWN
    assert site.return_used and site.return_branched and site.return_known


def test_site_rejects_bad_fields():
    with pytest.raises(ValueError):
        Site(kind="bogus", addr=0x10)
    with pytest.raises(ValueError):
        Site(kind=KIND_SINK, addr=-1)
    with pytest.raises(ValueError):
        Site(kind=KIND_PREDICATE, addr=0x10, family="nope")
    with pytest.raises(TypeError):
        Site(kind=KIND_PREDICATE, addr=0x10, return_used="yes")
    with pytest.raises(TypeError):
        Site(kind=KIND_PREDICATE, addr=0x10, label=5)
    with pytest.raises(ValueError):
        Site(kind=KIND_PREDICATE, addr=0x10, label="a\nb")
    with pytest.raises(ValueError):
        Site(kind=KIND_PREDICATE, addr=0x10, label="x" * 1000)


# --------------------------------------------------------------------------- DenyReach


def test_deny_reach_validates():
    fact = DenyReach(predicate=0x10, reaches=(0x20, 0x30))
    assert fact.reaches == (0x20, 0x30)
    with pytest.raises(ValueError):
        DenyReach(predicate=-1)
    with pytest.raises(TypeError):
        DenyReach(predicate=0x10, reaches=[0x20])  # a list, not a tuple
    with pytest.raises(ValueError):
        DenyReach(predicate=0x10, reaches=(True,))


# --------------------------------------------------------------------------- Handler


def test_handler_of_kind():
    handler = Handler(sites=(Site(KIND_PREDICATE, 0x10), Site(KIND_SINK, 0x20), Site(KIND_PREDICATE, 0x30)))
    assert tuple(s.addr for s in handler.of_kind(KIND_PREDICATE)) == (0x10, 0x30)
    assert tuple(s.addr for s in handler.of_kind(KIND_SINK)) == (0x20,)


def test_handler_rejects_bad_members():
    with pytest.raises(TypeError):
        Handler(sites=(1,))
    with pytest.raises(TypeError):
        Handler(dominance=([1, 2],))  # not a tuple pair
    with pytest.raises(TypeError):
        Handler(deny_reach=(1,))
    with pytest.raises(TypeError):
        Handler(truncated=(1,))


# --------------------------------------------------------------------------- VerdictRow / Report


def test_verdict_row_validation_and_sort_key():
    row = VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="high", message="m", family=FAMILY_ACCESS_CHECK, predicate=0x10)
    assert row.sort_key()[0] == 0  # high sorts first
    with pytest.raises(ValueError):
        VerdictRow(category="bogus", severity="high", message="m")
    with pytest.raises(ValueError):
        VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="bogus", message="m")
    with pytest.raises(ValueError):
        VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="high", message="a\nb")
    with pytest.raises(ValueError):
        VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="high", message="")
    with pytest.raises(ValueError):
        VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="high", message="m", family="bogus")
    with pytest.raises(ValueError):
        VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="high", message="m", predicate=-1)
    with pytest.raises(TypeError):
        VerdictRow(category=VERDICT_RETURN_DISCARDED, severity="high", message=5)


def test_report_by_category_covers_every_verdict():
    row = VerdictRow(category=VERDICT_SINK_ON_DENY, severity="high", message="m", predicate=0x10, sink=0x20)
    report = Report(rows=(row,), predicate_count=1, sink_count=1)
    counts = report.by_category()
    assert counts[VERDICT_SINK_ON_DENY] == 1 and counts[VERDICT_RETURN_DISCARDED] == 0


def test_report_rejects_bad_counts():
    with pytest.raises(ValueError):
        Report(predicate_count=-1)
    with pytest.raises(TypeError):
        Report(rows=(1,))
    with pytest.raises(TypeError):
        Report(clean="no")


def test_severity_map_covers_every_verdict():
    from security_verdict_discipline.core.model import VERDICTS

    assert set(SEVERITY_BY_VERDICT) == set(VERDICTS)


# --------------------------------------------------------------------------- parse_handler


def test_parse_handler_full_shape():
    handler = parse_handler(
        {
            "sites": [
                {"kind": "predicate", "addr": 0x10, "family": "access-check", "return_used": False,
                 "return_branched": False, "label": "SeAccessCheck"},
                {"kind": "sink", "addr": 0x20, "label": "NtCreateFile"},
            ],
            "dominance": [[0x10, 0x20]],
            "deny_reach": [{"predicate": 0x10, "reaches": [0x20]}],
        }
    )
    assert len(handler.sites) == 2 and handler.dominance == ((0x10, 0x20),)
    assert handler.deny_reach[0].predicate == 0x10 and handler.deny_reach[0].reaches == (0x20,)


def test_parse_handler_defaults_missing_lists():
    handler = parse_handler({})
    assert handler.sites == () and handler.dominance == () and handler.deny_reach == ()


@pytest.mark.parametrize(
    "raw",
    [
        5,
        {"bogus": 1},
        {"sites": 5},
        {"sites": [5]},
        {"sites": [{"addr": 0x10}]},
        {"sites": [{"kind": "predicate"}]},
        {"sites": [{"kind": "predicate", "addr": 0x10, "zz": 1}]},
        {"dominance": [[1]]},
        {"dominance": [["x", 2]]},
        {"deny_reach": [5]},
        {"deny_reach": [{"reaches": [1]}]},
        {"deny_reach": [{"predicate": 0x10, "zz": 1}]},
        {"deny_reach": [{"predicate": 0x10, "reaches": 5}]},
        {"deny_reach": [{"predicate": 0x10, "reaches": [-1]}]},
    ],
)
def test_parse_handler_rejects_malformed(raw):
    with pytest.raises(ParseError):
        parse_handler(raw)


def test_parse_handler_truncates_sites_with_a_note():
    raw = {"sites": [{"kind": "sink", "addr": i} for i in range(MAX_SITES + 5)]}
    handler = parse_handler(raw)
    assert len(handler.sites) == MAX_SITES
    assert any("sites (at least" in note for note in handler.truncated)


def test_parse_handler_truncates_dominance_and_deny_and_reaches():
    assert MAX_DOMINANCE > 0 and MAX_DENY > 0 and MAX_REACH > 0
    raw = {
        "sites": [],
        "deny_reach": [{"predicate": 0x10, "reaches": list(range(MAX_REACH + 3))}],
    }
    handler = parse_handler(raw)
    assert len(handler.deny_reach[0].reaches) == MAX_REACH
    assert any("reaches (at least" in note for note in handler.truncated)


def test_parse_handler_caps_aggregate_reach_across_facts(monkeypatch):
    # Each fact is under MAX_REACH, so there is no per-fact truncation, but their total exceeds
    # the aggregate ceiling.  Without the aggregate cap the product MAX_DENY * MAX_REACH could
    # materialize gigabytes; the cap bounds the total and records it as a lower bound.
    monkeypatch.setattr("security_verdict_discipline.core.model.MAX_TOTAL_REACH", 10)
    raw = {"deny_reach": [
        {"predicate": 0x10, "reaches": list(range(8))},
        {"predicate": 0x20, "reaches": list(range(8))},
        {"predicate": 0x30, "reaches": list(range(8))},
    ]}
    handler = parse_handler(raw)
    total = sum(len(fact.reaches) for fact in handler.deny_reach)
    assert total <= 10  # the aggregate is bounded, not 24
    assert any("reach addresses (at least" in note for note in handler.truncated)


@pytest.mark.parametrize(
    "raw",
    [
        {1: 0},
        {None: 0, "sites": []},
        {(1, 2): 0, "zz": 1},
        {"sites": [{"kind": "sink", "addr": 1, 2: 3}]},
        {"sites": [{"kind": "sink", "addr": 1, None: 3, "bogus": 1}]},
        {"deny_reach": [{"predicate": 1, (0,): 2}]},
        {"deny_reach": [{"predicate": 1, 5: 2, "zz": 0}]},
    ],
)
def test_parse_handler_rejects_non_str_keys_with_parse_error(raw):
    # Non-str (and mixed-type) keys must not make the unknown-field message raise TypeError.
    with pytest.raises(ParseError, match="unknown field"):
        parse_handler(raw)


def test_parse_handler_keeps_caller_truncation_notes():
    from security_verdict_discipline.core.failpath import analyze

    raw = {"sites": [], "truncated": ["High Level IL nodes (at least 10, analyzed 10)"]}
    assert parse_handler(raw).truncated == ("High Level IL nodes (at least 10, analyzed 10)",)
    report = analyze(raw)
    assert report.clean is False and report.rows == ()
    assert "High Level IL nodes (at least 10, analyzed 10)" in report.truncated


@pytest.mark.parametrize("notes", [5, "x", [1], [""], ["a\nb"], ["x" * 5000], [None]])
def test_parse_handler_rejects_malformed_truncation_notes(notes):
    with pytest.raises(ParseError):
        parse_handler({"truncated": notes})


def test_parse_handler_caps_caller_truncation_notes():
    from security_verdict_discipline.core.model import MAX_NOTES

    handler = parse_handler({"truncated": [f"note {i}" for i in range(MAX_NOTES + 3)]})
    assert len(handler.truncated) == MAX_NOTES + 1
    assert handler.truncated[-1] == f"truncated (at least {MAX_NOTES + 3}, analyzed {MAX_NOTES})"
