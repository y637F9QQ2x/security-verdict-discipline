"""Render a :class:`~.model.Report` as Markdown, plain text or a JSON-ready structure.

The adapter shows the Markdown in Binary Ninja; :func:`to_summary` (with the rows from
:func:`to_rows`) gives a headless caller such as bn-orchestrator-mcp the verdict as structured
data.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List, Optional

from .model import SEVERITIES, VERDICTS, Report, VerdictRow

__all__ = ("markdown_report", "text_report", "to_rows", "to_summary")

_CATEGORY_TITLES = MappingProxyType(
    {
        "sink-reached-on-deny-path": "Sink reached on the deny path",
        "return-discarded": "Discarded security verdict",
        "return-stored-but-never-branched": "Stored verdict never branched on",
    }
)


def _addr(value: Optional[int]) -> str:
    return f"{value:#x}" if value is not None else "-"


def _cell(text: str) -> str:
    """Escape a value for a Markdown table cell so a pipe cannot split the row.

    A verdict message embeds a callee label the caller supplies, which may contain a literal
    ``|``; left raw it would add phantom columns and corrupt the rendered table.  Newlines are
    already rejected by the model, so escaping the backslash and the pipe is enough.
    """
    return text.replace("\\", "\\\\").replace("|", "\\|")


def to_rows(report: Report) -> List[Dict[str, Any]]:
    """The verdict rows as plain dictionaries (the ``rows`` entry of :func:`to_summary`)."""
    rows: List[Dict[str, Any]] = []
    for row in report.rows:
        rows.append(
            {
                "category": row.category,
                "severity": row.severity,
                "message": row.message,
                "family": row.family,
                "predicate": row.predicate,
                "sink": row.sink,
            }
        )
    return rows


def to_summary(report: Report) -> Dict[str, Any]:
    """A compact JSON-ready summary: counts, per-category totals, rows and truncation notes.

    An ``undecided`` list (the report's ``undecided, because ...`` lines) is added only when the
    report has one, so the summary of a report without them keeps its 1.0.1 keys.
    """
    by_category = report.by_category()
    summary: Dict[str, Any] = {
        "clean": report.clean,
        "counts": {
            "predicate": report.predicate_count,
            "sink": report.sink_count,
            "dominance": report.dominance_count,
            "deny_reach": report.deny_reach_count,
        },
        "by_category": {category: by_category[category] for category in VERDICTS},
        "by_severity": _by_severity(report),
        "rows": to_rows(report),
        "truncated": list(report.truncated),
    }
    if report.undecided:
        summary["undecided"] = list(report.undecided)
    return summary


def _by_severity(report: Report) -> Dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for row in report.rows:
        counts[row.severity] += 1
    return counts


def _counts_line(report: Report) -> str:
    return (
        f"{report.predicate_count} predicate and {report.sink_count} sink site(s); "
        f"{report.dominance_count} dominance edge(s), {report.deny_reach_count} deny-path fact(s)."
    )


def _row_line(row: VerdictRow) -> str:
    sites = f"predicate={_addr(row.predicate)} sink={_addr(row.sink)} family={row.family or '-'}"
    return f"[{row.severity}] {row.category}: {row.message} ({sites})"


def text_report(report: Report, title: str = "Security Verdict Discipline") -> str:
    """A plain-text report (also used as the plaintext body of the Markdown report)."""
    lines = [title, "=" * len(title), "", _counts_line(report), ""]
    if report.clean:
        lines.append("No security-verdict-discipline issues were found.")
    else:
        for row in report.rows:
            lines.append(_row_line(row))
    for line in report.undecided:
        lines.append(f"Undecided: {line}.")
    for note in report.truncated:
        lines.append(f"Note: {note}.")
    return "\n".join(lines).rstrip() + "\n"


def markdown_report(report: Report, title: str = "Security Verdict Discipline") -> str:
    """A Markdown report grouping the rows by verdict category, most severe first."""
    lines = [f"# {title}", "", _counts_line(report), ""]
    if report.clean:
        lines.append("No security-verdict-discipline issues were found.")
        for note in report.truncated:
            lines.append("")
            lines.append(f"> Note: {note}.")
        return "\n".join(lines).rstrip() + "\n"
    by_category = report.by_category()
    for category in VERDICTS:
        if not by_category[category]:
            continue
        lines.append(f"## {_CATEGORY_TITLES[category]} ({by_category[category]})")
        lines.append("")
        lines.append("| Severity | Family | Predicate | Sink | Detail |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in report.rows:
            if row.category != category:
                continue
            lines.append(
                f"| {row.severity} | {row.family or '-'} | {_addr(row.predicate)} | "
                f"{_addr(row.sink)} | {_cell(row.message)} |"
            )
        lines.append("")
    if report.undecided:
        lines.append(f"## Undecided ({len(report.undecided)})")
        lines.append("")
        for line in report.undecided:
            lines.append(f"- {line}.")
        lines.append("")
    for note in report.truncated:
        lines.append(f"> Note: {note}.")
    return "\n".join(lines).rstrip() + "\n"
