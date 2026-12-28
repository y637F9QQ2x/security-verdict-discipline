"""Where a predicate's verdict really goes: state calls, out parameters, the caller, another call.

Synthetic shapes only.  Each case is one that 1.0.1 reported as a finding although the return
value it judged carries no verdict this function must act on:

* a WinVerifyTrust state call (dwStateAction CLOSE or AUTO_CACHE_FLUSH) whose result is ignored;
* an API that delivers its verdict through an out parameter, judged only by its return value;
* a result returned to the caller (``return Pred(...)`` or a tail call);
* a result passed to another call.

A proven check keeps its row, an unproven state action keeps the row and says the role is
undecided, and a case the facts cannot settle is listed as undecided instead of a row.
"""

from __future__ import annotations

import binaryninja as bn
import pytest

from security_verdict_discipline import bn_adapter as adapter
from security_verdict_discipline.core.errors import ParseError
from security_verdict_discipline.core.failpath import analyze
from security_verdict_discipline.core.model import Site
from security_verdict_discipline.core.predicates import (
    VERDICTLESS_STATE_ACTIONS,
    state_action_layout,
    verdict_in_out_param,
)
from security_verdict_discipline.core.report import markdown_report, text_report, to_summary

PRED = 0x1000


def _site(**kwargs):
    site = {"kind": "predicate", "addr": PRED, "family": "signature-verify", "label": "WinVerifyTrust",
            "return_used": False, "return_branched": False}
    site.update(kwargs)
    return site


# Core tests


@pytest.mark.parametrize("action", sorted(VERDICTLESS_STATE_ACTIONS))
def test_proven_state_call_with_ignored_result_is_not_a_finding(action):
    report = analyze({"sites": [_site(takes_state_action=True, state_action=action)]})
    assert report.rows == () and report.undecided == () and report.clean is True


@pytest.mark.parametrize("action", [0, 1, 3])
def test_proven_check_with_ignored_result_stays_a_finding(action):
    report = analyze({"sites": [_site(takes_state_action=True, state_action=action)]})
    assert [row.category for row in report.rows] == ["return-discarded"]
    assert "undecided" not in report.rows[0].message


def test_unproven_state_action_keeps_the_row_and_says_undecided():
    report = analyze({"sites": [_site(takes_state_action=True)]})
    assert [row.category for row in report.rows] == ["return-discarded"]
    message = report.rows[0].message
    assert "undecided, because its dwStateAction value was not proven" in message


def test_state_action_without_the_capability_flag_changes_nothing():
    report = analyze({"sites": [_site(state_action=2)]})
    assert [row.category for row in report.rows] == ["return-discarded"]


@pytest.mark.parametrize("used", [False, True])
def test_out_parameter_verdict_is_undecided_not_a_row(used):
    report = analyze({"sites": [_site(family="identity-compare", label="CheckTokenMembership",
                                      return_used=used, out_param_verdict=True)]})
    assert report.rows == ()
    assert len(report.undecided) == 1 and "undecided, because" in report.undecided[0]
    assert "out parameter" in report.undecided[0] and report.clean is False


def test_out_parameter_verdict_with_a_tested_return_stays_counted_correct():
    report = analyze({"sites": [_site(family="access-check", label="AccessCheck", return_used=True,
                                      return_branched=True, out_param_verdict=True)]})
    assert report.rows == () and report.undecided == () and report.clean is True


def test_result_returned_to_the_caller_is_not_a_finding():
    for flags in ({"return_used": True}, {"return_used": False}):
        report = analyze({"sites": [_site(family="identity-compare", label="EqualSid", return_to_caller=True,
                                          **flags)]})
        assert report.rows == () and report.clean is True


def test_result_passed_to_another_call_is_undecided():
    report = analyze({"sites": [_site(family="status-query", label="NtQuerySecurityObject",
                                      return_used=True, passed_to_callee=True)]})
    assert report.rows == ()
    assert len(report.undecided) == 1 and "passed to another call" in report.undecided[0]


def test_passed_and_branched_result_is_correct():
    report = analyze({"sites": [_site(return_used=True, return_branched=True, passed_to_callee=True)]})
    assert report.rows == () and report.undecided == () and report.clean is True


def test_undecided_lines_are_rendered_and_summarized():
    report = analyze({"sites": [_site(family="identity-compare", label="CheckTokenMembership",
                                      out_param_verdict=True)]})
    assert "Undecided: CheckTokenMembership at 0x1000: undecided, because" in text_report(report)
    assert "## Undecided (1)" in markdown_report(report)
    assert "No security-verdict-discipline issues" not in text_report(report)
    assert to_summary(report)["undecided"] == list(report.undecided)
    assert "undecided" not in to_summary(analyze({"sites": []}))


def test_undecided_renders_beside_a_truncation_note():
    from security_verdict_discipline.core.model import Report

    report = Report(undecided=("X at 0x1: undecided, because of a test",), truncated=("sites (at least 2, analyzed 1)",))
    md = markdown_report(report)
    assert md.index("## Undecided (1)") < md.index("> Note: sites")
    with pytest.raises(TypeError):
        Report(undecided=["not a tuple"])
    with pytest.raises(TypeError):
        Report(undecided=(1,))


@pytest.mark.parametrize("bad", [-1, 1 << 32, "2", True, 2.0])
def test_state_action_must_be_a_dword(bad):
    with pytest.raises(ParseError):
        analyze({"sites": [_site(takes_state_action=True, state_action=bad)]})


@pytest.mark.parametrize("field", ["return_to_caller", "passed_to_callee", "out_param_verdict", "takes_state_action"])
def test_new_flags_must_be_bool(field):
    with pytest.raises(ParseError):
        analyze({"sites": [_site(**{field: 1})]})
    with pytest.raises(ValueError):
        Site(kind="predicate", addr=1, state_action=-5)


def test_catalog_helpers():
    assert verdict_in_out_param("advapi32!CheckTokenMembership") and verdict_in_out_param("__imp_AccessCheck")
    assert not verdict_in_out_param("SeAccessCheck") and not verdict_in_out_param("EqualSid")
    index, offsets = state_action_layout("WinVerifyTrustEx")
    assert index == 2 and offsets[8] == 0x30 and offsets[4] == 0x1C
    assert state_action_layout("BCryptVerifySignature") is None


# Adapter tests

PRED_T, OTHER_T = 0x9000, 0x9001
STRUCT = -0x88


def _call(view, name, site_addr, target, params=None, tail=False):
    view.define_symbol(target, name)
    cls = bn.HighLevelILTailcall if tail else bn.HighLevelILCall
    return cls(bn.HighLevelILConstPtr(constant=target, address=site_addr), list(params or []), address=site_addr)


def _wvt_function(view, stored, address_size=8, field=0x30, pointer=True):
    root = bn.HighLevelILBlock([_call(view, "WinVerifyTrust", PRED, PRED_T)])
    func = view.add_function(0x1000, "Verify", bn.HighLevelILFunction(root=root))
    func.arch = bn.Architecture(address_size)
    if pointer:
        func.parameter_values[(PRED, 2)] = bn.RegisterValue(STRUCT, bn.RegisterValueType.StackFrameOffset)
    if stored is not None:
        func.stack_values[(PRED, STRUCT + field, 4)] = bn.RegisterValue(stored, bn.RegisterValueType.ConstantValue)
    return func


def _wvt_site(func, view):
    handler = adapter.build_handler(func, view)
    return handler, next(s for s in handler["sites"] if s["addr"] == PRED)


def test_adapter_reads_a_close_state_action_and_the_core_stays_silent():
    view = bn.BinaryView()
    func = _wvt_function(view, 2)
    handler, site = _wvt_site(func, view)
    assert site["takes_state_action"] is True and site["state_action"] == 2
    assert analyze(handler).clean is True


def test_adapter_reads_the_x86_field_offset():
    view = bn.BinaryView()
    func = _wvt_function(view, 4, address_size=4, field=0x1C)
    handler, site = _wvt_site(func, view)
    assert site["state_action"] == 4 and analyze(handler).rows == ()


def test_adapter_keeps_a_verify_call_as_a_finding():
    view = bn.BinaryView()
    func = _wvt_function(view, 1)
    handler, site = _wvt_site(func, view)
    assert site["state_action"] == 1
    assert [row.category for row in analyze(handler).rows] == ["return-discarded"]


@pytest.mark.parametrize("case", ["no-constant", "no-pointer", "odd-size", "no-func"])
def test_adapter_leaves_an_unproven_state_action_unset(case):
    view = bn.BinaryView()
    func = _wvt_function(view, None if case == "no-constant" else 2, address_size=2 if case == "odd-size" else 8,
                         pointer=case != "no-pointer")
    if case == "no-func":
        walker = adapter._Walker(view)
        assert walker._state_action(PRED, state_action_layout("WinVerifyTrust")) is None
        return
    handler, site = _wvt_site(func, view)
    assert site["takes_state_action"] is True and "state_action" not in site
    rows = analyze(handler).rows
    assert len(rows) == 1 and "undecided" in rows[0].message


def test_adapter_treats_a_failing_dataflow_query_as_unproven():
    view = bn.BinaryView()
    func = _wvt_function(view, 2)

    def boom(*_args, **_kwargs):
        raise RuntimeError("no dataflow")

    func.get_parameter_at = boom
    _handler, site = _wvt_site(func, view)
    assert "state_action" not in site


def _var(index):
    return bn.Variable(bn.VariableSourceType.RegisterVariableSourceType, index, index)


def test_adapter_marks_a_tail_call_and_a_returned_result_as_the_callers():
    view = bn.BinaryView()
    tail = _call(view, "CheckTokenMembership", PRED, PRED_T, tail=True)
    func = view.add_function(0x1000, "Thunk", bn.HighLevelILFunction(root=bn.HighLevelILBlock([tail])))
    handler = adapter.build_handler(func, view)
    assert handler["sites"][0]["return_to_caller"] is True
    assert analyze(handler).rows == ()

    view = bn.BinaryView()
    ret = bn.HighLevelILRet([bn.HighLevelILCmpNe(_call(view, "EqualSid", PRED, PRED_T),
                                                  bn.HighLevelILConst(0, address=PRED), address=PRED)], address=PRED)
    func = view.add_function(0x1000, "Wrapper", bn.HighLevelILFunction(root=bn.HighLevelILBlock([ret])))
    handler = adapter.build_handler(func, view)
    assert handler["sites"][0]["return_to_caller"] is True and analyze(handler).clean is True


def test_adapter_follows_a_variable_to_a_return_and_to_a_call_argument():
    view = bn.BinaryView()
    ok = _var(1)
    init = bn.HighLevelILVarInit(ok, _call(view, "EqualSid", PRED, PRED_T), address=PRED)
    ret = bn.HighLevelILRet([bn.HighLevelILVar(ok, address=0x1010)], address=0x1010)
    func = view.add_function(0x1000, "Wrapper", bn.HighLevelILFunction(root=bn.HighLevelILBlock([init, ret])))
    handler = adapter.build_handler(func, view)
    assert handler["sites"][0]["return_to_caller"] is True and analyze(handler).rows == ()

    view = bn.BinaryView()
    status = _var(2)
    init = bn.HighLevelILVarInit(status, _call(view, "NtQuerySecurityObject", PRED, PRED_T), address=PRED)
    log = _call(view, "Convert", 0x1010, OTHER_T, params=[bn.HighLevelILVar(status, address=0x1010)])
    func = view.add_function(0x1000, "Query", bn.HighLevelILFunction(root=bn.HighLevelILBlock([init, log])))
    handler = adapter.build_handler(func, view)
    site = handler["sites"][0]
    assert site["passed_to_callee"] is True and site["return_to_caller"] is False
    report = analyze(handler)
    assert report.rows == () and len(report.undecided) == 1


def test_adapter_marks_a_result_nested_in_a_call_argument_as_passed():
    view = bn.BinaryView()
    inner = _call(view, "NtQuerySecurityObject", PRED, PRED_T)
    outer = _call(view, "Convert", 0x1010, OTHER_T, params=[inner])
    func = view.add_function(0x1000, "Query", bn.HighLevelILFunction(root=bn.HighLevelILBlock([outer])))
    site = next(s for s in adapter.build_handler(func, view)["sites"] if s["addr"] == PRED)
    assert site["passed_to_callee"] is True and site["return_used"] is True


def test_adapter_flags_out_parameter_apis():
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "CheckTokenMembership", PRED, PRED_T)])
    func = view.add_function(0x1000, "IsAdmin", bn.HighLevelILFunction(root=root))
    handler = adapter.build_handler(func, view)
    assert handler["sites"][0]["out_param_verdict"] is True
    report = analyze(handler)
    assert report.rows == () and len(report.undecided) == 1 and report.clean is False
