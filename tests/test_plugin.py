"""The plugin command: registration, the audit flow and the report."""

from __future__ import annotations

import binaryninja as bn
import pytest

from security_verdict_discipline import bn_adapter as adapter
from security_verdict_discipline import plugin

PRED, SINK = 0x10, 0x20


@pytest.fixture(autouse=True)
def _reset_registration():
    """The plugin module is imported once, but the fake API is reset per test; re-register each time."""
    plugin._REGISTERED = False
    yield
    plugin._REGISTERED = False


def _call(view, name, site_addr, target_addr):
    view.define_symbol(target_addr, name)
    return bn.HighLevelILCall(bn.HighLevelILConstPtr(constant=target_addr, address=site_addr), [], address=site_addr)


def _function_with_issue():
    """A handler whose SeAccessCheck result is discarded before a sensitive sink."""
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "SeAccessCheck", PRED, 0x900), _call(view, "NtCreateFile", SINK, 0x901)])
    func = view.add_function(0x1000, "DriverDispatch", bn.HighLevelILFunction(root=root))
    return view, func


def test_valid_function_guard():
    view = bn.BinaryView()
    func = view.add_function(0x1000, "f")
    assert plugin._valid_function(view, func) is True
    assert plugin._valid_function(None, func) is False
    assert plugin._valid_function(view, None) is False


def test_audit_runs_as_a_cancellable_background_task():
    plugin.register()
    view, func = _function_with_issue()
    task = plugin.audit_discipline(view, func)
    assert isinstance(task, bn.BackgroundTaskThread)
    assert task.can_cancel is True  # the UI offers a cancel button
    assert task in bn.BackgroundTaskThread.started and task.finished is True


def test_audit_logs_report_without_ui():
    plugin.register()
    view, func = _function_with_issue()
    task = plugin.audit_discipline(view, func)
    report = task.report
    assert report is not None and not report.clean
    assert bn.logs("info")  # the plaintext report went to the log
    assert view.reports == []  # no UI, no markdown report shown


def test_audit_shows_markdown_report_with_ui():
    plugin.register()
    bn.UI_ENABLED = True
    view, func = _function_with_issue()
    plugin.audit_discipline(view, func)
    assert view.reports and "Security Verdict Discipline" in view.reports[0][0]
    assert "Discarded security verdict" in view.reports[0][1]


def test_audit_logs_summary_when_report_off():
    plugin.register()
    bn.Settings.values["security_verdict_discipline.showReport"] = False
    view, func = _function_with_issue()
    report = plugin.audit_discipline(view, func).report
    assert report is not None
    assert view.reports == []
    assert any("finding(s)" in text for text in bn.logs("info"))


def test_audit_can_be_cancelled_before_the_walk():
    plugin.register()
    view, func = _function_with_issue()
    task = plugin._AuditTask(view, func)
    task.cancel()  # a cancel before start: the walk polls it and the task yields no report
    task.run()
    assert task.report is None
    assert any("cancelled" in text for text in bn.logs("warn"))


def test_audit_handles_parse_error(monkeypatch):
    plugin.register()
    monkeypatch.setattr(adapter, "build_handler", lambda func, bv, should_cancel=None: {"sites": "broken"})
    view, func = _function_with_issue()
    task = plugin.audit_discipline(view, func)
    assert task.report is None
    assert task.finished is True
    assert bn.logs("error")


def test_safe_wrapper_reports_and_never_raises(monkeypatch):
    plugin.register()
    command = bn.PluginCommand.find("Security Verdict Discipline\\Audit Security Verdict Discipline")
    assert command is not None

    def _boom(func, bv, should_cancel=None):
        raise RuntimeError("core unavailable")

    monkeypatch.setattr(adapter, "build_handler", _boom)
    view, func = _function_with_issue()
    task = command.action(view, func)  # the exception is caught in the task, not raised
    assert task.report is None and task.finished is True
    assert bn.logs("error")


def test_unclassified_calls_are_ignored():
    plugin.register()
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "printf", 0x10, 0x900), _call(view, "memcpy", 0x20, 0x901)])
    func = view.add_function(0x1000, "plain", bn.HighLevelILFunction(root=root))
    report = plugin.audit_discipline(view, func).report
    assert report.clean is True


def test_impersonation_calls_are_not_classified_as_predicates():
    plugin.register()
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "RpcImpersonateClient", 0x10, 0x900), _call(view, "NtCreateFile", 0x20, 0x901)])
    func = view.add_function(0x1000, "RpcHandler", bn.HighLevelILFunction(root=root))
    report = plugin.audit_discipline(view, func).report
    assert report.clean is True  # the impersonation API is carved out, so no predicate, no finding


def test_audit_logs_the_verdict_rows_when_report_off():
    # With showReport off, the verdict itself (category, predicate and sink) goes to the log,
    # not only a count line.
    plugin.register()
    bn.Settings.values["security_verdict_discipline.showReport"] = False
    view, func = _function_with_issue()
    report = plugin.audit_discipline(view, func).report
    assert report is not None and report.rows
    logged = "\n".join(bn.logs("info"))
    for row in report.rows:
        assert row.category in logged
        assert f"predicate={row.predicate:#x}" in logged
