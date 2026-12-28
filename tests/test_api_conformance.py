"""Check the Binary Ninja API surface the plugin uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core, so its Python
sources are parsed with ``ast`` instead.  The module is skipped when no installation is
found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import os

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "highlevelil.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES: dict = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters, or None for existence only)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register_for_function", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "run", None),
    ("plugin.py", "BackgroundTaskThread", "start", None),
    ("plugin.py", "BackgroundTask", "finish", None),
    ("plugin.py", "BackgroundTask", "cancelled", None),
    ("plugin.py", "BackgroundTask", "progress", None),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key"]),
    ("highlevelil.py", "HighLevelILFunction", "root", None),
    ("highlevelil.py", "HighLevelILFunction", "instructions", None),
    ("highlevelil.py", "HighLevelILFunction", "source_function", None),
    ("highlevelil.py", "HighLevelILInstruction", "operation", None),
    ("highlevelil.py", "HighLevelILInstruction", "address", None),
    ("highlevelil.py", "HighLevelILInstruction", "parent", None),
    ("highlevelil.py", "HighLevelILInstruction", "detailed_operands", None),
    ("binaryview.py", "BinaryView", "get_symbol_at", ["addr"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("function.py", "Function", "name", None),
    ("function.py", "Function", "start", None),
    ("function.py", "Function", "hlil", None),
    ("function.py", "Function", "arch", None),
    ("function.py", "Function", "get_parameter_at", ["addr", "func_type", "i"]),
    ("function.py", "Function", "get_stack_contents_at", ["addr", "offset", "size"]),
    ("architecture.py", "Architecture", "address_size", None),
    ("variable.py", "RegisterValue", "value", None),
    ("variable.py", "RegisterValue", "type", None),
    ("interaction.py", None, "show_message_box", ["title", "text"]),
]


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda value: str(value))
def test_real_api_has_the_member(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


def _enum_names(class_name):
    values = set()
    for node in find_class("enums.py", class_name).body:
        if isinstance(node, ast.Assign):
            values |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return values


@pytest.mark.parametrize(
    "class_name",
    ["HighLevelILOperation", "VariableSourceType", "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult",
     "RegisterValueType"],
)
def test_fake_enum_members_exist_in_the_real_api(class_name):
    real = _enum_names(class_name)
    for member_ in getattr(fake, class_name):
        assert member_.name in real, (class_name, member_.name)


def test_hlil_operation_names_used_by_the_adapter_exist():
    from security_verdict_discipline import bn_adapter

    real = _enum_names("HighLevelILOperation")
    used = {text for text in _string_constants(bn_adapter) if text.startswith("HLIL_")}
    assert used and used <= real, sorted(used - real)


def _string_constants(module):
    path = module.__file__
    with open(path, encoding="utf-8") as handle:
        source_tree = ast.parse(handle.read())
    return {node.value for node in ast.walk(source_tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
