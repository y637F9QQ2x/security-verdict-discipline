"""Rendering a report as Markdown, plain text and a JSON-ready structure."""

from __future__ import annotations

from security_verdict_discipline.core.failpath import analyze
from security_verdict_discipline.core.model import VERDICTS, Report
from security_verdict_discipline.core.report import markdown_report, text_report, to_rows, to_summary

PRED, SINK = 0x1000, 0x2000


def _report_with_rows():
    return analyze(
        {
            "sites": [
                {"kind": "predicate", "addr": PRED, "family": "access-check", "label": "SeAccessCheck",
                 "return_used": True, "return_branched": True},
                {"kind": "sink", "addr": SINK, "label": "NtCreateFile"},
            ],
            "dominance": [[PRED, SINK]],
            "deny_reach": [{"predicate": PRED, "reaches": [SINK]}],
        }
    )


def test_clean_report_markdown_and_text():
    report = Report(clean=True)
    assert "No security-verdict-discipline issues" in markdown_report(report)
    assert "No security-verdict-discipline issues" in text_report(report)
    assert markdown_report(report).endswith("\n") and text_report(report).endswith("\n")


def test_report_with_rows_renders_tables():
    report = _report_with_rows()
    md = markdown_report(report, "Title")
    assert md.startswith("# Title")
    assert "Sink reached on the deny path (1)" in md
    assert "| Severity | Family | Predicate | Sink | Detail |" in md
    assert "0x1000" in md and "0x2000" in md
    text = text_report(report)
    assert "sink-reached-on-deny-path" in text


def test_to_rows_and_summary_shapes():
    report = _report_with_rows()
    rows = to_rows(report)
    assert rows and set(rows[0]) == {"category", "severity", "message", "family", "predicate", "sink"}
    summary = to_summary(report)
    assert set(summary) == {"clean", "counts", "by_category", "by_severity", "rows", "truncated"}
    assert set(summary["by_category"]) == set(VERDICTS)
    assert sum(summary["by_category"].values()) == len(report.rows)
    assert summary["counts"]["predicate"] == 1 and summary["counts"]["deny_reach"] == 1


def test_markdown_escapes_pipe_in_a_label():
    report = analyze(
        {"sites": [{"kind": "predicate", "addr": PRED, "family": "access-check", "label": "a|b",
                    "return_used": False, "return_branched": False}]}
    )
    md = markdown_report(report)
    assert "a\\|b" in md  # the pipe is escaped so it cannot split the table row


def test_truncation_notes_rendered():
    report = analyze(
        {"sites": [{"kind": "predicate", "addr": PRED, "family": "access-check",
                    "return_used": True, "return_branched": True}],
         "deny_reach": []}
    )
    # inject a truncation note via a fresh Report to exercise the note rendering paths
    noted = Report(rows=report.rows, truncated=("sites (at least 5, analyzed 3)",), clean=report.clean,
                   predicate_count=report.predicate_count)
    assert "Note: sites (at least 5, analyzed 3)." in markdown_report(noted)
    assert "Note: sites (at least 5, analyzed 3)." in text_report(noted)
