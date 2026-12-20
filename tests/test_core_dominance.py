"""The dominance reachability relation and the guarded-sink enumeration."""

from __future__ import annotations

from security_verdict_discipline.core.dominance import dominance_reach, dominates, guarded_sinks
from security_verdict_discipline.core.model import KIND_SINK, WorkBudget
from security_verdict_discipline.core.model import parse_handler


def _handler(dominance, sinks=()):
    sites = [{"kind": "sink", "addr": a} for a in sinks]
    return parse_handler({"sites": sites, "dominance": [list(p) for p in dominance]})


def test_dominance_reach_is_reflexive_and_transitive():
    handler = _handler([(0x10, 0x20), (0x20, 0x30)])
    reach = dominance_reach(handler, frozenset({0x10, 0x20}))
    assert reach[0x10] == frozenset({0x10, 0x20, 0x30})
    assert reach[0x20] == frozenset({0x20, 0x30})


def test_dominates_query():
    handler = _handler([(0x10, 0x20)])
    reach = dominance_reach(handler, frozenset({0x10}))
    assert dominates(reach, 0x10, 0x10) is True  # reflexive
    assert dominates(reach, 0x10, 0x20) is True
    assert dominates(reach, 0x10, 0x30) is False
    assert dominates(reach, 0x99, 0x20) is False  # unknown source


def test_guarded_sinks_excludes_self_and_undominated():
    handler = _handler([(0x10, 0x20)], sinks=(0x10, 0x20, 0x30))
    reach = dominance_reach(handler, frozenset({0x10}))
    sinks = handler.of_kind(KIND_SINK)
    guarded = guarded_sinks(reach, 0x10, sinks, WorkBudget())
    addrs = {s.addr for s in guarded}
    assert addrs == {0x20}  # 0x10 is itself, 0x30 is not dominated


def test_guarded_sinks_stops_on_budget():
    handler = _handler([(0x10, 0x20), (0x10, 0x30)], sinks=(0x20, 0x30))
    reach = dominance_reach(handler, frozenset({0x10}))
    sinks = handler.of_kind(KIND_SINK)
    out = guarded_sinks(reach, 0x10, sinks, WorkBudget(1))
    assert len(out) <= 1  # the scan stopped before enumerating every sink


def test_dominance_reach_charges_every_edge_on_a_dense_graph():
    # A complete graph: every node dominates every other, so each source scans O(k^2) edges and
    # the whole walk is O(k^3).  Charging only on new-node discovery (the old bug) spent only
    # O(k^2) and never tripped the default budget, leaving the walk cubic; charging per edge
    # examined means the default budget IS exhausted well before the walk could run away.
    k = 200
    addrs = [0x1000 + 0x10 * i for i in range(k)]
    dominance = [(a, b) for a in addrs for b in addrs if a != b]
    handler = _handler(dominance)
    budget = WorkBudget()  # the full MAX_WORK ceiling
    dominance_reach(handler, frozenset(addrs), budget)
    assert budget.exhausted is True  # the dense scan is bounded, not cubic-unbounded


def test_dominance_reach_bounds_memory_under_budget():
    addrs = [0x1000 + 0x10 * i for i in range(100)]
    dominance = [(addrs[i], addrs[i + 1]) for i in range(len(addrs) - 1)]
    handler = _handler(dominance)
    budget = WorkBudget(30)
    reach = dominance_reach(handler, frozenset(addrs), budget)
    assert budget.exhausted is True
    total = sum(len(entry) for entry in reach.values())
    assert total <= 30 + len(addrs)  # bounded, not the triangular number
    for addr in addrs:
        assert addr in reach[addr]  # every source stays at least reflexive
