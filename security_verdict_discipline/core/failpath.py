"""Sink-reached-on-deny-path, and the top-level composition of the three-category verdict.

:func:`deny_map` turns the supplied deny-path facts into a lookup from a predicate address to
the set of addresses reachable on its deny or error edge.  A sink is reported
``sink-reached-on-deny-path`` when the predicate both dominates it (so the predicate is the
guard, see :mod:`.dominance`) and the sink is in that deny-reachable set, so the guarded
operation still runs although the check reported denial.

:func:`evaluate` composes the three detectors (the two return-discipline detectors of
:mod:`.retflow` and this deny-path detector) into the ordered, capped verdict rows, and
:func:`analyze` is the one-call entry the adapter and bn-orchestrator-mcp use: it parses the raw
facts and returns a :class:`~.model.Report`.  Both raise only :class:`~.errors.ParseError` on
bad input.  A predicate whose handling the facts cannot settle adds an ``undecided, because ...``
line to :attr:`~.model.Report.undecided` instead of a row (see :func:`~.retflow.undecided_reason`).
"""

from __future__ import annotations

from typing import Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from .dominance import dominance_reach, guarded_sinks
from .errors import ParseError
from .model import (
    FAMILY_UNKNOWN,
    KIND_PREDICATE,
    KIND_SINK,
    MAX_ROWS,
    MAX_WORK,
    SEVERITIES,
    SEVERITY_BY_VERDICT,
    VERDICT_SINK_ON_DENY,
    Handler,
    Report,
    Site,
    VerdictRow,
    WorkBudget,
    parse_handler,
)

__all__ = ("analyze", "deny_map", "evaluate")


def deny_map(handler: Handler) -> Mapping[int, FrozenSet[int]]:
    """Map each predicate address with a deny-path fact to its deny-reachable address set.

    When more than one fact names the same predicate, the reachable sets are unioned (a
    conservative merge: any edge that reaches the sink is enough to report it).
    """
    merged: Dict[int, Set[int]] = {}
    for fact in handler.deny_reach:
        merged.setdefault(fact.predicate, set()).update(fact.reaches)
    return {predicate: frozenset(addrs) for predicate, addrs in merged.items()}


def _hex(addr: int) -> str:
    return f"{addr:#x}"


def _label(site: Site) -> str:
    return f"{site.label} at {_hex(site.addr)}" if site.label else f"the call at {_hex(site.addr)}"


def _family_text(site: Site) -> str:
    if site.family and site.family != FAMILY_UNKNOWN:
        return f"{site.family} predicate"
    return "security predicate"


class _Collector:
    """Gathers verdict rows up to :data:`~.model.MAX_ROWS`, keeping the most severe ones.

    Truncation is by severity, not arrival order: once the cap is reached a new row of a higher
    severity displaces a kept row of the weakest severity, so a ``high`` finding offered after
    many ``medium`` ones is never silently lost behind the cap.  The dropped count feeds the
    report's 'at least N' note.  Each severity has its own bucket so the displacement is
    constant time even when millions of rows are offered.
    """

    def __init__(self) -> None:
        self._buckets: Mapping[str, List[VerdictRow]] = {severity: [] for severity in SEVERITIES}
        self.rows: List[VerdictRow] = []
        self.dropped = 0
        self.exhausted = False
        self.undecided: List[str] = []
        self._total = 0

    def offer(self, row: VerdictRow) -> None:
        severity = row.severity
        if self._total < MAX_ROWS:
            self._buckets[severity].append(row)
            self._total += 1
            return
        weakest = self._weakest()
        if weakest is not None and SEVERITIES.index(severity) < SEVERITIES.index(weakest):
            self._buckets[weakest].pop()
            self._buckets[severity].append(row)
        self.dropped += 1

    def _weakest(self) -> Optional[str]:
        """The least-severe severity that currently holds a row, or None when empty."""
        for severity in reversed(SEVERITIES):
            if self._buckets[severity]:
                return severity
        return None

    def finalize(self) -> List[VerdictRow]:
        """Flatten the buckets into the sorted row list (most severe first) and return it."""
        rows: List[VerdictRow] = []
        for severity in SEVERITIES:
            rows.extend(self._buckets[severity])
        rows.sort(key=VerdictRow.sort_key)
        self.rows = rows
        return rows


def _sink_on_deny(predicate: Site, sink: Site) -> VerdictRow:
    return VerdictRow(
        category=VERDICT_SINK_ON_DENY,
        severity=SEVERITY_BY_VERDICT[VERDICT_SINK_ON_DENY],
        message=(
            f"{_label(sink)} is reached on the deny path of {_label(predicate)} "
            f"({_family_text(predicate)}) although the predicate guards it; the operation runs "
            "when the check reported denial or failure"
        ),
        family=predicate.family,
        predicate=predicate.addr,
        sink=sink.addr,
    )


def _collect(handler: Handler, budget: Optional[WorkBudget] = None) -> _Collector:
    """Run the three detectors over ``handler`` and return the collector (rows plus dropped).

    The dominance-reach expansion and the guarded-sink walk spend from ``budget`` so the whole
    analysis is bounded even when every list is at its cap; the collector's ``exhausted`` flag
    records whether the walk stopped early.  Passing a budget lets a caller (or a test) set a
    tighter ceiling.
    """
    if budget is None:
        budget = WorkBudget(MAX_WORK)
    # imported lazily so a test can monkeypatch retflow.return_verdict on the module.
    from . import retflow

    predicates = handler.of_kind(KIND_PREDICATE)
    sinks = handler.of_kind(KIND_SINK)
    reach = dominance_reach(handler, frozenset(site.addr for site in predicates), budget)
    deny = deny_map(handler)
    collector = _Collector()

    for predicate in predicates:
        row = retflow.return_verdict(predicate)
        if row is not None:
            collector.offer(row)
        reason = retflow.undecided_reason(predicate)
        if reason is not None:
            collector.undecided.append(reason)
        if budget.exhausted:
            continue
        deny_set = deny.get(predicate.addr)
        if not deny_set:
            continue
        for sink in guarded_sinks(reach, predicate.addr, sinks, budget):
            if sink.addr in deny_set:
                collector.offer(_sink_on_deny(predicate, sink))

    collector.finalize()
    collector.exhausted = budget.exhausted
    return collector


def evaluate(handler: Handler, budget: Optional[WorkBudget] = None) -> List[VerdictRow]:
    """The verdict rows for ``handler``, most severe first.

    The list is ordered and capped at :data:`~.model.MAX_ROWS`; when more rows exist the cap
    keeps the most severe (see :class:`_Collector`).  The dropped count and the work-budget note
    are surfaced by :func:`analyze`, which is the entry a consumer should prefer when it needs
    to know the verdict was truncated.
    """
    return _collect(handler, budget).rows


def analyze(raw: object) -> Report:
    """Parse the supplied handler facts and return the :class:`~.model.Report`.

    Raises :class:`~.errors.ParseError` on malformed input.  The report carries the site counts,
    the verdict rows and any truncation notes from parsing or row capping.
    """
    handler = parse_handler(raw)
    collector = _collect(handler)
    truncated = list(handler.truncated)
    if collector.exhausted:
        truncated.append(
            "analysis work budget reached; the verdict is a lower bound and may miss some findings"
        )
    if collector.dropped:
        total = len(collector.rows) + collector.dropped
        truncated.append(f"verdict rows (at least {total}, reported {len(collector.rows)})")
    return _report_from(handler, collector.rows, truncated, collector.undecided)


def _report_from(handler: Handler, rows: List[VerdictRow], truncated: List[str], undecided: List[str]) -> Report:
    try:
        return Report(
            rows=tuple(rows),
            predicate_count=len(handler.of_kind(KIND_PREDICATE)),
            sink_count=len(handler.of_kind(KIND_SINK)),
            dominance_count=len(handler.dominance),
            deny_reach_count=len(handler.deny_reach),
            truncated=tuple(truncated),
            clean=not rows and not truncated and not undecided,
            undecided=tuple(undecided),
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - rows and counts were validated above
        raise ParseError(str(exc), "report") from exc
