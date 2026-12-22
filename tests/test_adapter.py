"""The Binary Ninja adapter: name classification and fact gathering from the High Level IL."""

from __future__ import annotations

import binaryninja as bn
import pytest

from security_verdict_discipline import bn_adapter as adapter
from security_verdict_discipline.core.failpath import analyze
from security_verdict_discipline.core.model import KIND_PREDICATE, KIND_SINK

PRED_T, SINK_T = 0x9000, 0x9001
PRED, SINK = 0x10, 0x20


def _call(view, name, site_addr, target_addr):
    view.define_symbol(target_addr, name)
    dest = bn.HighLevelILConstPtr(constant=target_addr, address=site_addr)
    return bn.HighLevelILCall(dest, [], address=site_addr)


def _function(view, root):
    return view.add_function(0x1000, "DriverDispatch", bn.HighLevelILFunction(root=root))


def test_classify_site():
    assert adapter.classify_site("SeAccessCheck") == (KIND_PREDICATE, "access-check")
    assert adapter.classify_site("GetTokenInformation") == (KIND_PREDICATE, "token-query")
    assert adapter.classify_site("NtCreateFile") == (KIND_SINK, "unknown")
    assert adapter.classify_site("RpcImpersonateClient") is None  # carved out
    assert adapter.classify_site("printf") is None


def test_callee_name_direct_and_indirect():
    view = bn.BinaryView()
    view.define_symbol(0x9000, "SeAccessCheck")
    direct = bn.HighLevelILCall(bn.HighLevelILConstPtr(constant=0x9000, address=0x10), [], address=0x10)
    assert adapter.callee_name(view, direct) == "SeAccessCheck"
    indirect = bn.HighLevelILCall(bn.HighLevelILVar(bn.Variable(bn.VariableSourceType.RegisterVariableSourceType, 0, 1)),
                                  [], address=0x12)
    assert adapter.callee_name(view, indirect) is None
    missing = bn.HighLevelILCall(bn.HighLevelILConstPtr(constant=0xdead, address=0x14), [], address=0x14)
    assert adapter.callee_name(view, missing) is None


def test_build_handler_discarded_return():
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "SeAccessCheck", PRED, PRED_T), _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    kinds = {site["addr"]: site["kind"] for site in handler["sites"]}
    assert kinds == {PRED: KIND_PREDICATE, SINK: KIND_SINK}
    pred = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred["return_used"] is False and pred["family"] == "access-check"
    report = analyze(handler)
    assert "return-discarded" in {row.category for row in report.rows}


def test_build_handler_stored_return():
    view = bn.BinaryView()
    var = bn.Variable(bn.VariableSourceType.StackVariableSourceType, 0, 0x10, "status")
    pred = _call(view, "GetTokenInformation", PRED, PRED_T)
    var_init = bn.HighLevelILVarInit(var, pred, address=PRED)
    root = bn.HighLevelILBlock([var_init, _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    pred_site = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred_site["return_used"] is True and pred_site["return_branched"] is False
    assert "return-stored-but-never-branched" in {row.category for row in analyze(handler).rows}


def test_build_handler_branched_return_in_condition():
    view = bn.BinaryView()
    pred = _call(view, "SeAccessCheck", PRED, PRED_T)
    condition = bn.HighLevelILCmpE(pred, bn.HighLevelILConst(0, address=0x14), address=0x14)
    guard = bn.HighLevelILIf(condition, bn.HighLevelILBlock([bn.HighLevelILRet([], address=0x18)]), address=0x14)
    root = bn.HighLevelILBlock([guard, _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    pred_site = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred_site["return_branched"] is True
    # the deny branch returns, so the sink after the if is not reached on the deny path
    assert handler["deny_reach"] == []
    assert analyze(handler).clean is True


def test_build_handler_sink_on_deny_when_both_arms_fall_through():
    view = bn.BinaryView()
    pred = _call(view, "SeAccessCheck", PRED, PRED_T)
    condition = bn.HighLevelILCmpE(pred, bn.HighLevelILConst(0, address=0x14), address=0x14)
    guard = bn.HighLevelILIf(condition, bn.HighLevelILBlock([]), bn.HighLevelILBlock([]), address=0x14)
    root = bn.HighLevelILBlock([guard, _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    assert [PRED, SINK] in handler["dominance"]
    assert handler["deny_reach"] == [{"predicate": PRED, "reaches": [SINK]}]
    assert "sink-reached-on-deny-path" in {row.category for row in analyze(handler).rows}


def test_build_handler_sink_on_deny_via_assigned_var():
    view = bn.BinaryView()
    var = bn.Variable(bn.VariableSourceType.StackVariableSourceType, 0, 0x10, "granted")
    pred = _call(view, "AccessCheck", PRED, PRED_T)
    var_init = bn.HighLevelILVarInit(var, pred, address=PRED)
    condition = bn.HighLevelILCmpE(bn.HighLevelILVar(var, address=0x14), bn.HighLevelILConst(0, address=0x14), address=0x14)
    guard = bn.HighLevelILIf(condition, bn.HighLevelILBlock([]), bn.HighLevelILBlock([]), address=0x14)
    root = bn.HighLevelILBlock([var_init, guard, _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    pred_site = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred_site["return_branched"] is True
    assert handler["deny_reach"] == [{"predicate": PRED, "reaches": [SINK]}]


def test_build_handler_empty_without_hlil():
    view = bn.BinaryView()

    class _NoHlil:
        start = 0x1000
        name = "x"
        hlil = None

    handler = adapter.build_handler(_NoHlil(), view)
    assert handler == {"sites": [], "dominance": [], "deny_reach": []}


def test_impersonation_calls_are_not_recorded():
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "RpcImpersonateClient", PRED, PRED_T), _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    addrs = {site["addr"] for site in handler["sites"]}
    assert PRED not in addrs and SINK in addrs  # the impersonation call is carved out


def test_walker_stops_at_max_depth_without_recursion_error(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DEPTH", 3)
    view = bn.BinaryView()
    shallow = _call(view, "SeAccessCheck", PRED, PRED_T)
    deep_sink = _call(view, "NtCreateFile", SINK, SINK_T)
    nested = bn.HighLevelILBlock([deep_sink])
    for _ in range(8):
        nested = bn.HighLevelILBlock([nested])
    root = bn.HighLevelILBlock([shallow, nested])
    func = _function(view, root)
    handler = adapter.build_handler(func, view)
    addrs = {site["addr"] for site in handler["sites"]}
    assert PRED in addrs  # shallow site recorded
    assert SINK not in addrs  # the site nested past MAX_DEPTH is truncated, never recorded


def test_vars_in_depth_guard_returns_without_recursion(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DEPTH", 2)
    var = bn.Variable(bn.VariableSourceType.StackVariableSourceType, 0, 0x10, "v")
    node = bn.HighLevelILVar(var)
    for _ in range(6):
        node = bn.HighLevelILBlock([node])
    assert adapter._vars_in(node) == []  # the variable is below the depth cap


def test_build_handler_caps_the_dominance_edge_list(monkeypatch):
    # N tracked calls in one straight-line block dominate each other pairwise, so the edge list
    # is O(N^2).  The edge cap bounds it (and the time spent building it) and logs a warning;
    # without the cap the adapter builds the dense graph that drives the core's O(k^3) walk.
    monkeypatch.setattr(adapter, "MAX_EDGES", 10)
    view = bn.BinaryView()
    calls = [_call(view, "SeAccessCheck", 0x100 + 0x10 * i, 0x9000 + i) for i in range(8)]
    func = _function(view, bn.HighLevelILBlock(calls))
    handler = adapter.build_handler(func, view)
    assert len(handler["dominance"]) <= 10  # bounded, not 8*7/2 = 28
    assert bn.logs("warn", "dominance edges reached the cap")


def test_build_handler_polls_cancellation(monkeypatch):
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "SeAccessCheck", PRED, PRED_T), _call(view, "NtCreateFile", SINK, SINK_T)])
    func = _function(view, root)
    handler = adapter.build_handler(func, view, should_cancel=lambda: True)
    # the walk polls should_cancel at its first node and bails, recording nothing
    assert handler == {"sites": [], "dominance": [], "deny_reach": []}


def test_log_and_ui_helpers():
    adapter.log("warn", "hello")
    assert bn.logs("warn", "hello")
    assert adapter.ui_enabled() is False
    bn.UI_ENABLED = True
    assert adapter.ui_enabled() is True


def test_show_report_logs_without_ui():
    view = bn.BinaryView()
    adapter.show_report(view, "T", "# md", "plain")
    assert view.reports == [] and bn.logs("info", "plain")


def test_function_name_fallback():
    class _Bad:
        @property
        def name(self):
            raise RuntimeError("no name")

    assert adapter.function_name(_Bad()) == "function"


# --------------------------------------------------------------------------- regression tests


def _var(name="granted"):
    return bn.Variable(bn.VariableSourceType.StackVariableSourceType, 0, 0x10, name)


def _rows(handler):
    return {row.category for row in analyze(handler).rows}


def test_sink_inside_the_allow_arm_is_not_on_the_deny_path():
    # granted = AccessCheck(...); if (granted) { NtCreateFile(...); }  -- the canonical correct
    # pattern: neither arm returns, but the sink runs only on the allow outcome.
    view = bn.BinaryView()
    var = _var()
    var_init = bn.HighLevelILVarInit(var, _call(view, "AccessCheck", PRED, PRED_T), address=PRED)
    condition = bn.HighLevelILVar(var, address=0x14)
    guard = bn.HighLevelILIf(condition, bn.HighLevelILBlock([_call(view, "NtCreateFile", SINK, SINK_T)]), address=0x14)
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([var_init, guard])), view)
    assert [PRED, SINK] in handler["dominance"]  # the predicate does dominate the sink
    assert handler["deny_reach"] == []
    assert "sink-reached-on-deny-path" not in _rows(handler)


def test_sink_inside_the_arm_of_a_call_condition_is_not_on_the_deny_path():
    # if (SeAccessCheck(...)) { NtCreateFile(...); }
    view = bn.BinaryView()
    condition = _call(view, "SeAccessCheck", PRED, PRED_T)
    guard = bn.HighLevelILIf(condition, bn.HighLevelILBlock([_call(view, "NtCreateFile", SINK, SINK_T)]), address=0x14)
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([guard])), view)
    assert handler["deny_reach"] == []
    assert analyze(handler).clean is True


def test_sink_after_a_weak_if_is_still_on_the_deny_path():
    # if (granted) { log(); }  NtCreateFile(...);  -- the sink after the if runs on both outcomes.
    view = bn.BinaryView()
    var = _var()
    var_init = bn.HighLevelILVarInit(var, _call(view, "AccessCheck", PRED, PRED_T), address=PRED)
    arm_sink = _call(view, "NtOpenFile", 0x30, 0x9002)
    guard = bn.HighLevelILIf(bn.HighLevelILVar(var, address=0x14), bn.HighLevelILBlock([arm_sink]), address=0x14)
    after = _call(view, "NtCreateFile", SINK, SINK_T)
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([var_init, guard, after])), view)
    assert handler["deny_reach"] == [{"predicate": PRED, "reaches": [SINK]}]  # 0x30 (in the arm) left out


def test_predicate_nested_in_an_unrelated_if_body_is_discarded():
    # if (irp != 0) { SeAccessCheck(...); NtCreateFile(...); }  -- the enclosing if tests irp,
    # not the predicate, so the predicate result is discarded.
    view = bn.BinaryView()
    irp = _var("irp")
    condition = bn.HighLevelILCmpNe(bn.HighLevelILVar(irp, address=0x8), bn.HighLevelILConst(0, address=0x8), address=0x8)
    body = bn.HighLevelILBlock([_call(view, "SeAccessCheck", PRED, PRED_T), _call(view, "NtCreateFile", SINK, SINK_T)])
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([bn.HighLevelILIf(condition, body, address=0x8)])), view)
    pred = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred["return_used"] is False and pred["return_branched"] is False
    assert "return-discarded" in _rows(handler)


def test_predicate_as_a_single_statement_arm_is_discarded():
    # In real HLIL an arm can be the statement itself, so the call's direct parent is the IF.
    view = bn.BinaryView()
    irp = _var("irp")
    guard = bn.HighLevelILIf(bn.HighLevelILVar(irp, address=0x8), _call(view, "SeAccessCheck", PRED, PRED_T), address=0x8)
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([guard])), view)
    pred = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred["return_used"] is False and pred["return_branched"] is False


def test_stored_predicate_nested_in_an_unrelated_if_is_stored_but_never_branched():
    view = bn.BinaryView()
    irp = _var("irp")
    status = bn.Variable(bn.VariableSourceType.StackVariableSourceType, 1, 0x18, "status")
    store = bn.HighLevelILVarInit(status, _call(view, "GetTokenInformation", PRED, PRED_T), address=PRED)
    guard = bn.HighLevelILIf(bn.HighLevelILVar(irp, address=0x8), bn.HighLevelILBlock([store]), address=0x8)
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([guard])), view)
    pred = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred["return_used"] is True and pred["return_branched"] is False
    assert "return-stored-but-never-branched" in _rows(handler)


def test_predicate_in_a_loop_condition_is_branched():
    view = bn.BinaryView()
    loop = bn.HighLevelILWhile(_call(view, "SeAccessCheck", PRED, PRED_T), bn.HighLevelILBlock([]), address=0x8)
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([loop])), view)
    pred = next(s for s in handler["sites"] if s["addr"] == PRED)
    assert pred["return_used"] is True and pred["return_branched"] is True


def _exit_statement(view, kind):
    if kind == "goto":
        return bn.HighLevelILGoto("fail", address=0x18)
    if kind == "noret":
        return bn.HighLevelILBlock([_call(view, "KeBugCheckEx", 0x16, 0x9003), bn.HighLevelILNoret(address=0x18)])
    if kind == "tailcall":
        view.define_symbol(0x9004, "FailRequest")
        return bn.HighLevelILTailcall(bn.HighLevelILConstPtr(constant=0x9004, address=0x18), [], address=0x18)
    return {"unreachable": bn.HighLevelILUnreachable, "break": bn.HighLevelILBreak,
            "continue": bn.HighLevelILContinue, "ret": bn.HighLevelILRet}[kind](address=0x18)


@pytest.mark.parametrize("kind", ["ret", "goto", "noret", "tailcall", "unreachable", "break", "continue"])
def test_an_arm_that_exits_stops_the_deny_path(kind):
    # if (!granted) goto fail / KeBugCheckEx() / return Fail() / break / ...;  NtCreateFile(...);
    view = bn.BinaryView()
    var = _var()
    var_init = bn.HighLevelILVarInit(var, _call(view, "AccessCheck", PRED, PRED_T), address=PRED)
    condition = bn.HighLevelILCmpE(bn.HighLevelILVar(var, address=0x14), bn.HighLevelILConst(0, address=0x14), address=0x14)
    guard = bn.HighLevelILIf(condition, _exit_statement(view, kind), address=0x14)
    root = bn.HighLevelILBlock([var_init, guard, _call(view, "NtCreateFile", SINK, SINK_T)])
    handler = adapter.build_handler(_function(view, root), view)
    assert handler["deny_reach"] == []
    assert "sink-reached-on-deny-path" not in _rows(handler)


def test_depth_cap_is_noted_in_the_handler_and_the_report(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DEPTH", 3)
    view = bn.BinaryView()
    nested = bn.HighLevelILBlock([_call(view, "NtCreateFile", SINK, SINK_T)])
    for _ in range(8):
        nested = bn.HighLevelILBlock([nested])
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock([nested])), view)
    assert any("nesting depth (at least 4, analyzed 3)" in note for note in handler["truncated"])
    assert bn.logs("warn", "depth cap of 3")
    report = analyze(handler)
    assert report.clean is False and any("nesting depth" in note for note in report.truncated)


def test_node_cap_is_noted_in_the_handler_and_the_report(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_NODES", 4)
    view = bn.BinaryView()
    calls = [_call(view, "NtCreateFile", 0x100 + 0x10 * i, 0x9000 + i) for i in range(10)]
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock(calls)), view)
    assert any("High Level IL nodes (at least 4, analyzed 4 per walk)" in note for note in handler["truncated"])
    assert bn.logs("warn", "cap of 4 nodes")
    report = analyze(handler)
    assert report.clean is False and report.rows == ()


def test_edge_cap_is_noted_in_the_report(monkeypatch):
    # MAX_EDGES equals the core's MAX_DOMINANCE, so the core never sees an over-long list; the
    # adapter must pass the cap on itself or a truncated analysis would read as clean.
    monkeypatch.setattr(adapter, "MAX_EDGES", 3)
    view = bn.BinaryView()
    calls = [_call(view, "NtCreateFile", 0x100 + 0x10 * i, 0x9000 + i) for i in range(5)]
    handler = adapter.build_handler(_function(view, bn.HighLevelILBlock(calls)), view)
    assert any("dominance edges (at least 3, analyzed 3)" in note for note in handler["truncated"])
    report = analyze(handler)
    assert report.clean is False and any("dominance edges" in note for note in report.truncated)


def test_uncapped_walk_carries_no_truncation_note():
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "SeAccessCheck", PRED, PRED_T)])
    assert "truncated" not in adapter.build_handler(_function(view, root), view)


def _nested_weak_ifs(levels):
    var = _var("irp")
    node = bn.HighLevelILBlock([bn.HighLevelILNop()])
    for _ in range(levels):
        node = bn.HighLevelILIf(bn.HighLevelILVar(var), bn.HighLevelILBlock([node]))
    return bn.HighLevelILBlock([node])


def test_gating_helpers_spend_the_node_budget(monkeypatch):
    # Without a budget, the arm scans of nested ifs re-walk every subtree once per enclosing if
    # (about nodes x depth).  The helpers now count against MAX_NODES like the main walkers.
    root = _nested_weak_ifs(60)
    visits = {"n": 0}
    real_children = adapter._children

    def counting(node):
        visits["n"] += 1
        return real_children(node)

    monkeypatch.setattr(adapter, "_children", counting)
    monkeypatch.setattr(adapter, "MAX_NODES", 100)
    walker = adapter._Walker(bn.BinaryView())
    walker.scan_gating(root)
    assert walker.nodes <= 100
    assert walker.node_capped is True
    assert visits["n"] <= 6 * 100  # bounded by the budget, not by 60 x subtree size


def test_gating_helpers_poll_cancellation():
    polls = {"n": 0}

    def cancel():
        polls["n"] += 1
        return True

    walker = adapter._Walker(bn.BinaryView(), should_cancel=cancel)
    walker.nodes = 0x400  # the next poll point
    assert walker._contains_exit(bn.HighLevelILBlock([bn.HighLevelILNop()])) is True  # unreadable arm stops
    assert walker.cancelled is True and polls["n"] == 1
    into = set()
    walker._call_addrs_in(bn.HighLevelILCall(bn.HighLevelILConstPtr(constant=1), [], address=0x40), into)
    assert into == set()
    assert adapter._vars_in(bn.HighLevelILVar(_var()), walker=walker) == []
