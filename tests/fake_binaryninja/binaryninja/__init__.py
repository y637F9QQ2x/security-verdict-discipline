"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names Security Verdict Discipline touches exist here.  Signatures, property
names and enumeration values follow the Binary Ninja 6.0 Python API
(``tests/test_api_conformance.py`` compares them with a local installation when one is
available).  State the tests inspect (registered commands, log lines, reports, message
boxes) is recorded on module-level lists; call :func:`_reset` between tests.
"""

from __future__ import annotations

import enum
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

FAKE = True
__version__ = "6.0.0-fake"

# --------------------------------------------------------------------------- logging

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


def logs(level: str, needle: str = "") -> List[str]:
    return [text for lvl, text, _logger in LOG if lvl == level and needle in text]


# --------------------------------------------------------------------------- enums


class HighLevelILOperation(enum.IntEnum):
    HLIL_NOP = 0
    HLIL_BLOCK = 1
    HLIL_IF = 2
    HLIL_WHILE = 3
    HLIL_DO_WHILE = 4
    HLIL_FOR = 5
    HLIL_SWITCH = 6
    HLIL_CASE = 7
    HLIL_BREAK = 8
    HLIL_CONTINUE = 9
    HLIL_RET = 11
    HLIL_NORET = 12
    HLIL_GOTO = 13
    HLIL_VAR_INIT = 16
    HLIL_ASSIGN = 17
    HLIL_VAR = 21
    HLIL_DEREF = 25
    HLIL_CONST = 30
    HLIL_CONST_PTR = 32
    HLIL_ADD = 36
    HLIL_CMP_E = 67
    HLIL_CMP_NE = 68
    HLIL_CALL = 66
    HLIL_TAILCALL = 81
    HLIL_UNREACHABLE = 112


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# --------------------------------------------------------------------------- environment

UI_ENABLED = False


def core_ui_enabled() -> bool:
    return UI_ENABLED


# --------------------------------------------------------------------------- settings

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
    "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden", "requiresRestart",
    "uiSelectionAction", "quickSettingsGroup",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []
    fail_reads = False

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        if set(props) - _ALLOWED_PROPERTIES:
            return "unknown properties"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if Settings.fail_reads:
            raise RuntimeError("settings backend failure")
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key))

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []
        cls.fail_reads = False


# --------------------------------------------------------------------------- plugin commands


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any],
                              is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def register_for_high_level_il_instruction(cls, name: str, description: str, action: Callable[..., Any],
                                               is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("hlil_instruction", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Optional[RegisteredCommand]:
        for command in cls.registered:
            if command.name == name:
                return command
        return None

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


# --------------------------------------------------------------------------- background tasks


class BackgroundTaskThread:
    """``start()`` runs ``run()`` synchronously so the tests stay deterministic.

    Models ``binaryninja.plugin.BackgroundTaskThread``: ``progress`` is a settable text,
    ``cancelled`` records a cancel request and ``finish()`` marks the task done.
    """

    started: List["BackgroundTaskThread"] = []

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self.progress_texts: List[str] = []
        self.progress = initial_progress_text
        self._can_cancel = can_cancel
        self.cancelled = False
        self.finished = False

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def progress(self) -> str:
        return self.progress_texts[-1] if self.progress_texts else ""

    @progress.setter
    def progress(self, value: str) -> None:
        self.progress_texts.append(str(value))

    def cancel(self) -> None:
        self.cancelled = True

    def finish(self) -> None:
        self.finished = True

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        self.run()

    def join(self, timeout: Any = None) -> None:
        pass


# --------------------------------------------------------------------------- interaction

MESSAGES: List[Tuple[str, str, Any, Any]] = []


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, buttons, icon))
    return MessageBoxButtonResult.OKButton


# --------------------------------------------------------------------------- symbols and variables


class Symbol:
    def __init__(self, address: int, name: str, short_name: Optional[str] = None) -> None:
        self.address = address
        self.name = name
        self.short_name = short_name if short_name is not None else name


class Variable:
    def __init__(self, source_type: VariableSourceType, index: int, storage: int, name: str = "") -> None:
        self.source_type = source_type
        self.index = index
        self.storage = storage
        self.name = name


# --------------------------------------------------------------------------- High Level IL


class HighLevelILInstruction:
    operation = HighLevelILOperation.HLIL_NOP

    def __init__(self, address: int = 0, expr_type: Any = None) -> None:
        self.address = address
        self._parent: Any = None
        self._function: Any = None

    @property
    def parent(self) -> Any:
        return self._parent

    @property
    def function(self) -> Any:
        return self._function

    def _adopt(self, *children: Any) -> None:
        for child in children:
            items = child if isinstance(child, list) else [child]
            for item in items:
                if isinstance(item, HighLevelILInstruction):
                    item._parent = self

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return []

    @property
    def operands(self) -> List[Any]:
        return [operand for _name, operand, _type in self.detailed_operands]


class HighLevelILNop(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_NOP


class HighLevelILConst(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_CONST

    def __init__(self, constant: int, address: int = 0) -> None:
        super().__init__(address)
        self.constant = constant

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("constant", self.constant, "int")]


class HighLevelILConstPtr(HighLevelILConst):
    operation = HighLevelILOperation.HLIL_CONST_PTR


class HighLevelILVar(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_VAR

    def __init__(self, var: Variable, address: int = 0) -> None:
        super().__init__(address)
        self.var = var

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("var", self.var, "Variable")]


class HighLevelILCall(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_CALL

    def __init__(self, dest: HighLevelILInstruction, params: Optional[List[HighLevelILInstruction]] = None,
                 address: int = 0) -> None:
        super().__init__(address)
        self.dest = dest
        self.params = list(params or [])
        self._adopt(dest, self.params)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "HighLevelILInstruction"), ("params", self.params, "List")]


class HighLevelILTailcall(HighLevelILCall):
    operation = HighLevelILOperation.HLIL_TAILCALL


class HighLevelILVarInit(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_VAR_INIT

    def __init__(self, dest: Variable, src: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(address)
        self.dest = dest
        self.src = src
        self._adopt(src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "Variable"), ("src", self.src, "HighLevelILInstruction")]


class HighLevelILAssign(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_ASSIGN

    def __init__(self, dest: HighLevelILInstruction, src: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(address)
        self.dest = dest
        self.src = src
        self._adopt(dest, src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "HighLevelILInstruction"), ("src", self.src, "HighLevelILInstruction")]


class HighLevelILCmpE(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_CMP_E

    def __init__(self, left: HighLevelILInstruction, right: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(address)
        self.left = left
        self.right = right
        self._adopt(left, right)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("left", self.left, "HighLevelILInstruction"), ("right", self.right, "HighLevelILInstruction")]


class HighLevelILCmpNe(HighLevelILCmpE):
    operation = HighLevelILOperation.HLIL_CMP_NE


class HighLevelILRet(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_RET

    def __init__(self, src: Optional[List[HighLevelILInstruction]] = None, address: int = 0) -> None:
        super().__init__(address)
        self.src = list(src or [])
        self._adopt(self.src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "List")]


class HighLevelILNoret(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_NORET


class HighLevelILUnreachable(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_UNREACHABLE


class HighLevelILBreak(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_BREAK


class HighLevelILContinue(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_CONTINUE


class HighLevelILGoto(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_GOTO

    def __init__(self, target: Any = None, address: int = 0) -> None:
        super().__init__(address)
        self.target = target

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("target", self.target, "GotoLabel")]


class HighLevelILBlock(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_BLOCK

    def __init__(self, body: List[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(address)
        self.body = list(body)
        self._adopt(self.body)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("body", self.body, "List")]


class HighLevelILIf(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_IF

    def __init__(self, condition: HighLevelILInstruction, true: HighLevelILInstruction,
                 false: Optional[HighLevelILInstruction] = None, address: int = 0) -> None:
        super().__init__(address)
        self.condition = condition
        self.true = true
        self.false = false if false is not None else HighLevelILBlock([])
        self._adopt(condition, self.true, self.false)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("condition", self.condition, "HighLevelILInstruction"),
                ("true", self.true, "HighLevelILInstruction"), ("false", self.false, "HighLevelILInstruction")]


class HighLevelILWhile(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_WHILE

    def __init__(self, condition: HighLevelILInstruction, body: HighLevelILInstruction, address: int = 0) -> None:
        super().__init__(address)
        self.condition = condition
        self.body = body
        self._adopt(condition, body)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("condition", self.condition, "HighLevelILInstruction"),
                ("body", self.body, "HighLevelILInstruction")]


class HighLevelILSwitch(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_SWITCH

    def __init__(self, condition: HighLevelILInstruction, default: HighLevelILInstruction,
                 cases: List[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(address)
        self.condition = condition
        self.default = default
        self.cases = list(cases)
        self._adopt(condition, default, self.cases)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("condition", self.condition, "HighLevelILInstruction"),
                ("default", self.default, "HighLevelILInstruction"), ("cases", self.cases, "List")]


class HighLevelILFunction:
    def __init__(self, root: Optional[HighLevelILInstruction] = None, source_func: Any = None) -> None:
        self._root = root if root is not None else HighLevelILBlock([])
        self._source_function = source_func
        for node in _walk(self._root):
            node._function = self

    @property
    def root(self) -> HighLevelILInstruction:
        return self._root

    @property
    def source_function(self) -> Any:
        return self._source_function

    @property
    def instructions(self):
        return list(_walk(self._root))


def _walk(node: Any):
    if isinstance(node, HighLevelILInstruction):
        yield node
        for _name, value, _type in node.detailed_operands:
            items = value if isinstance(value, list) else [value]
            for item in items:
                if isinstance(item, HighLevelILInstruction):
                    yield from _walk(item)


# --------------------------------------------------------------------------- functions and views


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5


class RegisterValue:
    """A dataflow value: ``type`` and ``value`` as in ``binaryninja.variable.RegisterValue``."""

    def __init__(self, value: int = 0, type: RegisterValueType = RegisterValueType.UndeterminedValue) -> None:
        self.value = value
        self.type = type


class Architecture:
    def __init__(self, address_size: int = 8) -> None:
        self.address_size = address_size


class Function:
    def __init__(self, view: "BinaryView", start: int = 0x1000, name: str = "sub",
                 hlil: Optional[HighLevelILFunction] = None) -> None:
        self._view = view
        self._start = start
        self._name = name
        self._hlil = hlil if hlil is not None else HighLevelILFunction(source_func=self)
        self.arch = Architecture(8)
        #: Test hooks for the dataflow queries: ``(addr, index) -> RegisterValue`` and
        #: ``(addr, offset, size) -> RegisterValue``; anything missing is undetermined.
        self.parameter_values: Dict[Tuple[int, int], RegisterValue] = {}
        self.stack_values: Dict[Tuple[int, int, int], RegisterValue] = {}

    def get_parameter_at(self, addr: int, func_type: Any, i: int, arch: Any = None) -> RegisterValue:
        return self.parameter_values.get((addr, i), RegisterValue())

    def get_stack_contents_at(self, addr: int, offset: int, size: int, arch: Any = None) -> RegisterValue:
        return self.stack_values.get((addr, offset, size), RegisterValue())

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def hlil(self) -> HighLevelILFunction:
        return self._hlil


class BinaryView:
    def __init__(self, start: int = 0) -> None:
        self._start = start
        self._functions: List[Function] = []
        self._symbols: Dict[int, Symbol] = {}
        self.reports: List[Tuple[str, str, str]] = []

    @property
    def start(self) -> int:
        return self._start

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def add_function(self, start: int = 0x1000, name: str = "sub",
                     hlil: Optional[HighLevelILFunction] = None) -> Function:
        function = Function(self, start, name, hlil)
        self._functions.append(function)
        return function

    def define_symbol(self, address: int, name: str, short_name: Optional[str] = None) -> None:
        self._symbols[address] = Symbol(address, name, short_name)

    def get_symbol_at(self, addr: int, arch: Any = None) -> Optional[Symbol]:
        return self._symbols.get(addr)

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [f for f in self._functions if f.start == addr]

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))


# --------------------------------------------------------------------------- test helpers


def _reset() -> None:
    global UI_ENABLED
    LOG.clear()
    MESSAGES.clear()
    Settings._reset()
    PluginCommand._reset()
    BackgroundTaskThread.started.clear()
    UI_ENABLED = False
