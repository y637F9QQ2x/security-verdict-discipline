"""Binary Ninja glue: gather the security-verdict facts of a function and show the verdict.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.  Everything here
only *collects* facts from Binary Ninja objects (the function's High Level IL, the callee
names, the structured control flow) and hands them to the pure core, which makes every
decision.  The core never sees a Binary Ninja object or a byte.

The collection is deliberately conservative: dominance is read from the structured High Level
IL (a statement dominates the statements that follow it in its block and everything beneath
them; a branch or loop body does not dominate code outside it), and a sink counts as reachable
on the deny path only when the gating branch cannot be shown to stop the failure case (neither
arm returns), so a reported row is backed by control flow that always holds.  Limitations are
listed in the README.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import binaryninja as bn

from .core.model import FAMILY_UNKNOWN, KIND_PREDICATE, KIND_SINK
from .core.predicates import classify_name

__all__ = [
    "LOGGER_NAME",
    "SINK_NAMES",
    "build_handler",
    "callee_name",
    "classify_site",
    "function_name",
    "log",
    "show_report",
    "ui_enabled",
]

LOGGER_NAME = "Security Verdict Discipline"
#: Hard cap on the High Level IL nodes walked in one function.
MAX_NODES = 1 << 18
#: Hard cap on the High Level IL nesting depth descended in one function.  The node cap alone
#: does not bound depth (a single deep chain has depth ~= node count), so a function nested past
#: CPython's recursion limit would raise RecursionError; the walkers stop at this depth instead.
MAX_DEPTH = 512
#: Hard cap on the dominance edges emitted for one function.  N tracked security calls in one
#: straight-line block dominate each other pairwise, so the edge list and the time spent
#: building it are O(N^2); the node cap bounds N but not the edges, so capping the edges keeps
#: the walk bounded.  It matches the core's ``MAX_DOMINANCE`` so the core never truncates a list
#: the adapter already bounded; the overflow is logged at warn level, never dropped silently.
MAX_EDGES = 1 << 20

#: A default set of security-sensitive sinks a predicate's verdict is meant to guard.
SINK_NAMES = frozenset(
    {
        "ntcreatefile", "ntopenfile", "createfilew", "createfilea", "ntcreatekey", "ntopenkey",
        "regcreatekeyexw", "regcreatekeyexa", "regopenkeyexw", "regopenkeyexa", "ntsetvaluekey",
        "regsetvalueexw", "ntwritefile", "writefile", "ntdeviceiocontrolfile", "deviceiocontrol",
        "createprocessw", "createprocessa", "createprocessasuserw", "shellexecutew", "copyfilew",
        "movefileexw", "deletefilew", "ntcreateprocess", "ntcreateprocessex", "ntsetsecurityobject",
        "setnamedsecurityinfow", "setkernelobjectsecurity", "setfilesecurityw", "ntmapviewofsection",
        "mapviewoffile", "duplicatehandle", "ntduplicateobject",
    }
)


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}.get(
        level, bn.log_info
    )
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:  # a UI probe must never break a command
        return False


def classify_site(name: object) -> Optional[Tuple[str, str]]:
    """``(kind, family)`` for a callee name, or None when it is not tracked.

    A predicate yields ``(KIND_PREDICATE, family)``; a sink yields ``(KIND_SINK, FAMILY_UNKNOWN)``.
    Impersonation and revert APIs are carved out by :func:`~.core.predicates.classify_name`, so
    they are never predicates here.
    """
    family = classify_name(name)
    if family is not None:
        return KIND_PREDICATE, family
    from .core.predicates import normalize

    if normalize(name) in SINK_NAMES:
        return KIND_SINK, FAMILY_UNKNOWN
    return None


_CALL_OPS = ("HLIL_CALL", "HLIL_TAILCALL")


def _op_name(node: Any) -> str:
    try:
        return node.operation.name
    except Exception:
        return ""


def _address(node: Any) -> Optional[int]:
    addr = getattr(node, "address", None)
    return addr if isinstance(addr, int) and not isinstance(addr, bool) and addr >= 0 else None


def callee_name(bv: Any, node: Any) -> Optional[str]:
    """The name of the function a direct call targets, or None for an indirect call."""
    dest = getattr(node, "dest", None)
    constant = getattr(dest, "constant", None)
    if not (isinstance(constant, int) and not isinstance(constant, bool)):
        return None
    try:
        symbol = bv.get_symbol_at(constant)
    except Exception:
        return None
    if symbol is None:
        return None
    return str(getattr(symbol, "short_name", None) or getattr(symbol, "name", "") or "") or None


def _children(node: Any) -> Tuple[Tuple[str, Any], ...]:
    """``(role, child-instruction)`` pairs of ``node`` in operand order (list operands flattened)."""
    pairs: List[Tuple[str, Any]] = []
    try:
        operands = node.detailed_operands
    except Exception:
        return ()
    for role, value, _type in operands:
        items = value if isinstance(value, list) else [value]
        for item in items:
            if _is_instruction(item):
                pairs.append((str(role), item))
    return tuple(pairs)


def _is_instruction(value: Any) -> bool:
    return hasattr(value, "operation") and hasattr(value, "detailed_operands")


def _sure_and_maybe(node: Any) -> Tuple[List[Any], List[Any]]:
    """Split the children of ``node`` into always-executed and conditionally-executed ones.

    In a ``BLOCK`` every statement is always executed in order; in an ``if`` only the condition
    is, not the branches; in a ``switch`` only the condition; in a loop the condition (and any
    init/update), not the body.  Any other node evaluates all of its sub-expressions, so they
    are all "sure".  Under-approximating (treating a child as conditional when unsure) only
    drops dominance edges, never invents them.
    """
    op = _op_name(node)
    children = _children(node)
    if op == "HLIL_BLOCK":
        return [child for role, child in children if role == "body"], []
    if op == "HLIL_IF":
        sure_roles, conditional_roles = ("condition",), ("true", "false")
    elif op == "HLIL_SWITCH":
        sure_roles, conditional_roles = ("condition",), ("cases", "default", "body")
    elif op in ("HLIL_WHILE", "HLIL_DO_WHILE", "HLIL_FOR"):
        sure_roles, conditional_roles = ("condition", "init", "update"), ("body",)
    else:
        return [child for _role, child in children], []
    sure = [child for role, child in children if role in sure_roles]
    maybe = [child for role, child in children if role in conditional_roles]
    return sure, maybe


def _first(node: Any, role: str) -> Any:
    for name, child in _children(node):
        if name == role:
            return child
    return None


def _assigned_var(parent: Any) -> Optional[Tuple[int, int, int]]:
    """The variable an ASSIGN/VAR_INIT writes, as an identity triple, or None."""
    if parent is None:
        return None
    op = _op_name(parent)
    if op == "HLIL_VAR_INIT":
        return _var_identity(getattr(parent, "dest", None))
    if op == "HLIL_ASSIGN":
        return _var_identity(getattr(getattr(parent, "dest", None), "var", None))
    return None


def _var_identity(var: Any) -> Optional[Tuple[int, int, int]]:
    if var is None:
        return None
    try:
        source = var.source_type
        return (int(getattr(source, "value", source)), int(var.index), int(var.storage))
    except Exception:
        return None


def _vars_in(node: Any, depth: int = 0) -> List[Tuple[int, int, int]]:
    found: List[Tuple[int, int, int]] = []
    if node is None or depth > MAX_DEPTH:
        return found
    if _op_name(node) == "HLIL_VAR":
        identity = _var_identity(getattr(node, "var", None))
        if identity is not None:
            found.append(identity)
    for _role, child in _children(node):
        found.extend(_vars_in(child, depth + 1))
    return found


class _Walker:
    """Collects sites, dominance edges among them, and deny-path gating facts."""

    def __init__(self, bv: Any, should_cancel: Optional[Callable[[], bool]] = None) -> None:
        self.bv = bv
        self.should_cancel = should_cancel
        self.sites: Dict[int, Dict[str, Any]] = {}
        self.pred_dest_var: Dict[int, Optional[Tuple[int, int, int]]] = {}
        self.dominance: List[Tuple[int, int]] = []
        self.if_condition_vars: Set[Tuple[int, int, int]] = set()
        self.weak_vars: Set[Tuple[int, int, int]] = set()
        self.weak_calls: Set[int] = set()
        self.edges_capped = False
        self.cancelled = False
        self.nodes = 0

    def over_budget(self) -> bool:
        if self.nodes >= MAX_NODES:
            return True
        if self.should_cancel is not None and self.nodes & 0x3FF == 0 and self.should_cancel():
            self.cancelled = True
            return True
        return self.cancelled

    def collect_if_vars(self, node: Any, depth: int = 0) -> None:
        """Gather the variables any ``if`` tests, so return branches can be classified later."""
        if node is None or self.over_budget() or depth > MAX_DEPTH:
            return
        self.nodes += 1
        if _op_name(node) == "HLIL_IF":
            for var in _vars_in(_first(node, "condition")):
                self.if_condition_vars.add(var)
        for _role, child in _children(node):
            self.collect_if_vars(child, depth + 1)

    def scan_gating(self, node: Any, depth: int = 0) -> None:
        """Record the variables and call sites gated by an ``if`` whose arms both fall through.

        When neither arm of the ``if`` returns, the deny outcome of the tested predicate does
        not stop the failure case: control rejoins and reaches whatever the predicate dominates.
        """
        if node is None or self.over_budget() or depth > MAX_DEPTH:
            return
        self.nodes += 1
        if _op_name(node) == "HLIL_IF":
            true_b, false_b = _first(node, "true"), _first(node, "false")
            if not self._contains_ret(true_b) and not self._contains_ret(false_b):
                condition = _first(node, "condition")
                for var in _vars_in(condition):
                    self.weak_vars.add(var)
                self._call_addrs_in(condition)
        for _role, child in _children(node):
            self.scan_gating(child, depth + 1)

    def _contains_ret(self, node: Any, depth: int = 0) -> bool:
        if node is None or depth > MAX_DEPTH:
            return False
        if _op_name(node) == "HLIL_RET":
            return True
        for _role, child in _children(node):
            if self._contains_ret(child, depth + 1):
                return True
        return False

    def _call_addrs_in(self, node: Any, depth: int = 0) -> None:
        if node is None or depth > MAX_DEPTH:
            return
        if _op_name(node) in _CALL_OPS:
            addr = _address(node)
            if addr is not None:
                self.weak_calls.add(addr)
        for _role, child in _children(node):
            self._call_addrs_in(child, depth + 1)

    def prescan(self, node: Any, depth: int = 0) -> None:
        """Record predicate and sink sites and the return-value facts of each predicate."""
        if node is None or self.over_budget() or depth > MAX_DEPTH:
            return
        self.nodes += 1
        if _op_name(node) in _CALL_OPS:
            self._record_call(node)
        for _role, child in _children(node):
            self.prescan(child, depth + 1)

    def _record_call(self, node: Any) -> None:
        addr = _address(node)
        if addr is None:
            return
        name = callee_name(self.bv, node)
        classified = classify_site(name)
        if classified is None:
            return
        kind, family = classified
        site: Dict[str, Any] = {"kind": kind, "addr": addr, "family": family, "label": str(name or "")[:200]}
        if kind == KIND_PREDICATE:
            used, branched = self._return_facts(node)
            site["return_used"] = used
            site["return_branched"] = branched
            site["return_known"] = True
            self.pred_dest_var[addr] = _assigned_var(getattr(node, "parent", None))
        self.sites.setdefault(addr, site)

    def _return_facts(self, node: Any) -> Tuple[bool, bool]:
        """Whether a predicate call's result is used, and whether a use reaches an ``if``."""
        parent = getattr(node, "parent", None)
        used = parent is not None and _op_name(parent) != "HLIL_BLOCK"
        branched = False
        dest_var = _assigned_var(parent)
        if dest_var is not None and dest_var in self.if_condition_vars:
            branched = True
        ancestor = parent
        depth = 0
        while ancestor is not None and depth <= MAX_DEPTH:
            if _op_name(ancestor) == "HLIL_IF":
                branched = True
                break
            ancestor = getattr(ancestor, "parent", None)
            depth += 1
        return (used or branched, branched)

    def dominance_walk(self, node: Any, doms: Tuple[int, ...], depth: int = 0) -> Tuple[int, ...]:
        """Record dominance edges among sites; return the sites that always execute in ``node``."""
        if node is None or self.over_budget() or depth > MAX_DEPTH:
            return doms
        self.nodes += 1
        addr = _address(node)
        current = doms
        if addr is not None and _op_name(node) in _CALL_OPS and addr in self.sites:
            if len(self.dominance) < MAX_EDGES:
                for dominator in doms:
                    if dominator != addr:
                        self.dominance.append((dominator, addr))
                        if len(self.dominance) >= MAX_EDGES:
                            self.edges_capped = True
                            break
                # Only keep tracking this site as a dominator while the edge list has room; once
                # capped, do not grow ``doms`` so the per-node O(len(doms)) work stays bounded too.
                if not self.edges_capped:
                    current = doms + (addr,)
            else:
                self.edges_capped = True
        sure, maybe = _sure_and_maybe(node)
        running = current
        for child in sure:
            running = self.dominance_walk(child, running, depth + 1)
        for child in maybe:
            self.dominance_walk(child, running, depth + 1)
        return running


def _deny_reach(walker: _Walker) -> List[Dict[str, Any]]:
    """Deny-path facts: for each weakly gated predicate, the sink addresses it dominates.

    A predicate is weakly gated when its result is tested by an ``if`` whose arms both fall
    through (:meth:`_Walker.scan_gating`); then the sinks it dominates are reachable on the deny
    path.  The core intersects these with its own dominance relation, so a false edge here only
    adds a redundant check, never an unsound finding.
    """
    dominated_sinks: Dict[int, List[int]] = {}
    for dominator, dominated in walker.dominance:
        if walker.sites.get(dominated, {}).get("kind") == KIND_SINK:
            dominated_sinks.setdefault(dominator, []).append(dominated)
    facts: List[Dict[str, Any]] = []
    for addr, site in walker.sites.items():
        if site.get("kind") != KIND_PREDICATE:
            continue
        gated = addr in walker.weak_calls or (walker.pred_dest_var.get(addr) in walker.weak_vars
                                              and walker.pred_dest_var.get(addr) is not None)
        if not gated:
            continue
        reaches = sorted(set(dominated_sinks.get(addr, [])))
        if reaches:
            facts.append({"predicate": addr, "reaches": reaches})
    return facts


def _hlil_root(func: Any) -> Any:
    hlil = getattr(func, "hlil", None)
    if hlil is None:
        return None
    return getattr(hlil, "root", None)


def build_handler(func: Any, bv: Any, should_cancel: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """Gather the security-verdict-discipline facts of ``func`` as the core's handler dict.

    Returns ``{"sites": [...], "dominance": [...], "deny_reach": [...]}``.  Each predicate site
    carries its ``return_used`` and ``return_branched`` SSA facts; each deny-path fact lists the
    sink addresses a weakly gated predicate dominates.  ``should_cancel``, when given, is polled
    during each High Level IL walk so a long function can be cancelled from the background task.
    """
    root = _hlil_root(func)
    walker = _Walker(bv, should_cancel)
    if root is None:
        return {"sites": [], "dominance": [], "deny_reach": []}
    walker.collect_if_vars(root)
    walker.nodes = 0
    walker.scan_gating(root)
    walker.nodes = 0
    walker.prescan(root)
    walker.nodes = 0
    walker.dominance_walk(root, ())
    if walker.edges_capped:
        log("warn", f"dominance edges reached the cap of {MAX_EDGES}; the verdict is a lower bound")
    return {
        "sites": list(walker.sites.values()),
        "dominance": [list(pair) for pair in walker.dominance],
        "deny_reach": _deny_reach(walker),
    }


def function_name(func: Any) -> str:
    try:
        return str(func.name)
    except Exception:
        return "function"


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower) and ui_enabled():
        shower(title, markdown, plaintext)
    else:
        log("info", plaintext)
