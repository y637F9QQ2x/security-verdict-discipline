"""Predicate-dominates-sink: turn the dominance edges into a bounded reachability relation.

A sink is guarded by a predicate when the predicate dominates it (every path that reaches the
sink passes through the predicate first).  :func:`dominance_reach` expands the supplied
dominance edges into the set each predicate dominates, bounded by a :class:`~.model.WorkBudget`
so a long dominance chain cannot exhaust memory; :func:`dominates` queries the relation and
:func:`guarded_sinks` lists the sinks one predicate dominates.
"""

from __future__ import annotations

from typing import Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from .model import Handler, Site, WorkBudget

__all__ = ("dominance_reach", "dominates", "guarded_sinks")


def dominance_reach(
    handler: Handler, sources: FrozenSet[int], budget: Optional[WorkBudget] = None
) -> Mapping[int, FrozenSet[int]]:
    """For each address in ``sources``, the set of addresses it dominates (reflexively).

    The dominance edges form the relation ``a dominates b``; dominance is transitive, so the
    set reachable under the edges from a source is its full dominance set.  Reachability is
    computed only from the requested ``sources`` (the predicate addresses).

    The walk examines one graph edge per successor of every popped node, so its real cost is
    ``sum of out-degrees`` per source, which is cubic in a dense graph (a near-complete
    dominance relation), not merely quadratic in a chain.  ``budget`` is therefore charged for
    every edge examined, not only when a successor is newly discovered: a dense graph examines
    the same already-seen edges over and over, and charging only on discovery would let that
    rescanning run unbounded while the budget barely moved.  When the budget runs out the
    remaining sources are recorded as dominating only themselves (a lower bound), never dropped
    and never raising ``MemoryError``.  A caller that passes no budget gets the full
    :data:`~.model.MAX_WORK` ceiling.
    """
    if budget is None:
        budget = WorkBudget()
    successors: Dict[int, Set[int]] = {}
    for first, second in handler.dominance:
        successors.setdefault(first, set()).add(second)
    reach: Dict[int, FrozenSet[int]] = {}
    for source in sources:
        if budget.exhausted:
            reach[source] = frozenset((source,))
            continue
        seen: Set[int] = {source}
        stack = [source]
        while stack:
            node = stack.pop()
            for nxt in successors.get(node, ()):
                if not budget.spend():  # one unit per edge examined, seen or not
                    break
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
            if budget.exhausted:
                break
        reach[source] = frozenset(seen)
    return reach


def dominates(reach: Mapping[int, FrozenSet[int]], dominator: int, dominated: int) -> bool:
    """Whether ``dominator`` dominates ``dominated`` (always true when they are equal)."""
    if dominator == dominated:
        return True
    return dominated in reach.get(dominator, frozenset())


def guarded_sinks(
    reach: Mapping[int, FrozenSet[int]], predicate: int, sinks: Tuple[Site, ...], budget: WorkBudget
) -> Tuple[Site, ...]:
    """The sinks dominated by ``predicate``, spending one budget unit per candidate.

    Enumerating the guarded sinks of one predicate is ``O(sinks)``, so over every predicate it
    is quadratic; charging the budget here keeps the walk bounded and stops early (returning a
    prefix) once the budget is exhausted.  A sink that shares the predicate address is excluded:
    the predicate cannot guard itself.
    """
    out: List[Site] = []
    for sink in sinks:
        if not budget.spend():
            break
        if sink.addr == predicate:
            continue
        if dominates(reach, predicate, sink.addr):
            out.append(sink)
    return tuple(out)
