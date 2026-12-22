"""Binary Ninja registration for Security Verdict Discipline.

One function command, **Audit Security Verdict Discipline**, gathers the security-predicate
facts of the current function (see :mod:`.bn_adapter`), runs the pure core verdict and shows
the report.  :func:`register` is idempotent; the package entry point calls it once.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable, Optional

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.failpath import analyze
from .core.report import markdown_report, text_report

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "TITLE", "audit_discipline", "register"]

#: A function's High Level IL walk and the verdict walk can both take well over ~100 ms on a
#: large function, so the audit runs in a cancellable background task rather than on the UI
#: thread (Binary Ninja requires this of any non-trivial command).

TITLE = "Security Verdict Discipline"
MENU = "Security Verdict Discipline\\"
SETTINGS_GROUP = "security_verdict_discipline"

_IGNORED_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS: tuple = (
    (
        "security_verdict_discipline.showReport",
        {
            "title": "Show Report",
            "type": "boolean",
            "default": True,
            "description": "Show a Markdown report after an audit. With it off, the verdict only goes to the log.",
            "ignore": _IGNORED_SCOPES,
        },
    ),
)

_REGISTERED = False


def _ui() -> bool:
    return adapter.ui_enabled()


def _setting_bool(key: str, default: bool) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(key):
            return default
        return bool(settings.get_bool(key))
    except Exception:
        return default


def _message(title: str, text: str, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if _ui():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        try:
            bn.show_message_box(f"{TITLE}: {title}", text, bn.MessageBoxButtonSet.OKButtonSet, icon)
        except Exception:
            adapter.log("error", f"could not show a message box:\n{traceback.format_exc()}")


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            if _ui():
                _message("Audit failed", "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_function(bv: Any, func: Any) -> bool:
    try:
        return bv is not None and func is not None and isinstance(getattr(func, "start", None), int)
    except Exception:
        return False


class _AuditTask(bn.BackgroundTaskThread):
    """Gather the function's facts and compute the verdict off the UI thread, cancellably.

    ``build_handler`` polls :meth:`_cancelled` while it walks the High Level IL, and the task
    checks it again before the (bounded) core analysis, so a large function can be aborted.  The
    finished :class:`~.core.model.Report` is kept on :attr:`report` for the tests and callers.
    """

    def __init__(self, bv: Any, func: Any) -> None:
        super().__init__(f"{TITLE}: analyzing", True)
        self.bv = bv
        self.func = func
        self.report: Any = None
        self.completed = False

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        name = adapter.function_name(self.func)
        try:
            self.progress = f"{TITLE}: reading {name}"
            handler = adapter.build_handler(self.func, self.bv, should_cancel=self._cancelled)
            if self._cancelled():
                adapter.log("warn", f"{name}: the audit was cancelled")
                return
            self.progress = f"{TITLE}: evaluating {name}"
            report = analyze(handler)
        except ParseError as exc:
            _message("Audit", f"Could not analyze {name}: {exc}", error=True)
            return
        except Exception:
            adapter.log("error", f"the audit of {name} failed:\n{traceback.format_exc()}")
            if _ui():
                _message("Audit failed", "The command failed; the details are in the log.", error=True)
            return
        else:
            self.report = report
            self._present(name, report)
            self.completed = True
        finally:
            self.finish()

    def _present(self, name: str, report: Any) -> None:
        title = f"{TITLE}: {name}"
        for note in report.truncated:
            adapter.log("warn", f"{name}: {note}")
        if not _setting_bool("security_verdict_discipline.showReport", True):
            adapter.log(
                "info",
                f"{name}: {len(report.rows)} security-verdict-discipline finding(s) over "
                f"{report.predicate_count} predicate site(s)",
            )
            adapter.log("info", text_report(report, title))
            return
        adapter.show_report(self.bv, title, markdown_report(report, title), text_report(report, title))


def audit_discipline(bv: Any, func: Any) -> Optional["_AuditTask"]:
    """Command: audit the current function's security-verdict discipline in the background.

    Starts an :class:`_AuditTask` and returns it; the task does the walk, the verdict and the
    report display.  The returned task carries the finished :class:`~.core.model.Report` on its
    ``report`` attribute once it has run.
    """
    task = _AuditTask(bv, func)
    task.start()
    return task


COMMANDS: tuple = (
    (
        "function",
        MENU + "Audit Security Verdict Discipline",
        "Classify how this function consumes each security predicate's return value: discarded, "
        "stored but never branched, or a sink reached on the deny path",
        audit_discipline,
        _valid_function,
    ),
)

_REGISTRARS = {"function": "register_for_function"}


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register the setting {key}")


def register() -> bool:
    """Register the settings and command once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    for kind, name, description, action, is_valid in COMMANDS:
        getattr(bn.PluginCommand, _REGISTRARS[kind])(name, description, _safe(action), _guard(is_valid))
    return True


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper
