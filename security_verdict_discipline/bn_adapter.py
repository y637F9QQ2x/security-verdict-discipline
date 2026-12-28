"""Binary Ninja glue: gather the security-verdict facts of a function and show the verdict.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.  Everything here
only *collects* facts from Binary Ninja objects (the function's High Level IL, the callee
names, the structured control flow) and hands them to the pure core, which makes every
decision.  The core never sees a Binary Ninja object or a byte.

The collection is deliberately conservative: dominance is read from the structured High Level
IL (a statement dominates the statements that follow it in its block and everything beneath
them; a branch or loop body does not dominate code outside it), and a sink counts as reachable
on the deny path only when the gating branch cannot be shown to stop the failure case (neither
arm returns or otherwise exits) and the sink follows that branch rather than sitting in one of
its arms, so a reported row is backed by structured control flow.  Limitations are listed in
the README.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import binaryninja as bn

from .core.model import FAMILY_UNKNOWN, KIND_PREDICATE, KIND_SINK
from .core.predicates import classify_name, state_action_layout, verdict_in_out_param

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
#: Statements that leave the current arm instead of falling through to the code after it: a
#: return, a tail call, a call to a noreturn function, an unreachable marker, a goto to an error
#: label, and a loop ``break``/``continue``.  Treating any of them as stopping the failure case
#: can only under-report a deny-path sink, which is the documented safe direction.
_EXIT_OPS = ("HLIL_RET", "HLIL_TAILCALL", "HLIL_NORET", "HLIL_UNREACHABLE", "HLIL_GOTO", "HLIL_BREAK", "HLIL_CONTINUE")
#: Control-flow nodes whose ``condition`` operand is a branch and whose other operands are statements.
_CONTROL_OPS = ("HLIL_IF", "HLIL_WHILE", "HLIL_DO_WHILE", "HLIL_FOR", "HLIL_SWITCH")


def _op_name(node: Any) -> str:
    try:
        return node.operation.name
    except Exception:
        return ""


def _value_type(value: Any) -> str:
    """The ``RegisterValueType`` name of a Binary Ninja dataflow value, or "" when it has none."""
    try:
        return str(value.type.name)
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


def _vars_in(node: Any, depth: int = 0, walker: Optional["_Walker"] = None) -> List[Tuple[int, int, int]]:
    """The variables read under ``node``; with ``walker``, each node visited spends its budget."""
    found: List[Tuple[int, int, int]] = []
    if node is None or depth > MAX_DEPTH:
        return found
    if walker is not None:
        if walker.over_budget():
            return found
        walker.nodes += 1
    if _op_name(node) == "HLIL_VAR":
        identity = _var_identity(getattr(node, "var", None))
        if identity is not None:
            found.append(identity)
    for _role, child in _children(node):
        found.extend(_vars_in(child, depth + 1, walker))
    return found


def _slot(parent: Any, child: Any) -> str:
    """Where ``child`` sits in ``parent``: ``"statement"``, ``"condition"`` or ``"expression"``.

    A child of a ``BLOCK``, an arm or body of an ``if``/loop/``switch`` and a ``case`` body is a
    statement, so its value is discarded.  The ``condition`` operand of a control-flow node is a
    branch.  Anything else is a sub-expression whose value is consumed by ``parent``.  Children
    are matched with ``==`` (the real API compares instructions by expression index); when the
    child cannot be found among the operands it is treated as a condition, which suppresses a
    finding rather than inventing one.
    """
    op = _op_name(parent)
    if op == "HLIL_BLOCK":
        return "statement"
    if op not in _CONTROL_OPS and op != "HLIL_CASE":
        return "expression"
    role = None
    for name, item in _children(parent):
        try:
            same = bool(item == child)
        except Exception:
            same = False
        if same:
            role = name
            break
    if role is None or role == "condition":
        return "condition"
    if op == "HLIL_CASE" and role != "body":
        return "expression"
    return "statement"


class _Walker:
    """Collects sites, dominance edges among them, and deny-path gating facts."""

    def __init__(self, bv: Any, should_cancel: Optional[Callable[[], bool]] = None, func: Any = None) -> None:
        self.bv = bv
        self.func = func
        self.should_cancel = should_cancel
        self.sites: Dict[int, Dict[str, Any]] = {}
        self.pred_dest_var: Dict[int, Optional[Tuple[int, int, int]]] = {}
        self.dominance: List[Tuple[int, int]] = []
        self.if_condition_vars: Set[Tuple[int, int, int]] = set()
        #: Variables a ``return`` hands back to the caller, and variables passed as a call argument.
        self.return_vars: Set[Tuple[int, int, int]] = set()
        self.argument_vars: Set[Tuple[int, int, int]] = set()
        self.weak_vars: Set[Tuple[int, int, int]] = set()
        self.weak_calls: Set[int] = set()
        #: Call addresses inside the arms of the weakly gating ``if``, keyed by what it tests.  A
        #: sink there runs only on one outcome of the test, not after it, so it is not counted as
        #: reached on the deny path.
        self.weak_var_arms: Dict[Tuple[int, int, int], Set[int]] = {}
        self.weak_call_arms: Dict[int, Set[int]] = {}
        self.edges_capped = False
        self.node_capped = False
        self.depth_capped = False
        self.cancelled = False
        self.nodes = 0

    def over_budget(self) -> bool:
        if self.nodes >= MAX_NODES:
            self.node_capped = True
            return True
        if self.should_cancel is not None and self.nodes & 0x3FF == 0 and self.should_cancel():
            self.cancelled = True
            return True
        return self.cancelled

    def too_deep(self, depth: int) -> bool:
        """Whether ``depth`` is past :data:`MAX_DEPTH`; records the cap so the report notes it."""
        if depth > MAX_DEPTH:
            self.depth_capped = True
            return True
        return False

    def collect_if_vars(self, node: Any, depth: int = 0) -> None:
        """Gather the variables any ``if`` tests, so return branches can be classified later.

        The same pass records the variables a ``return`` hands back to the caller and the
        variables passed as an argument to a call, so a predicate result bound to such a variable
        reads as returned or passed on rather than as stored and dropped.
        """
        if node is None or self.over_budget() or self.too_deep(depth):
            return
        self.nodes += 1
        op = _op_name(node)
        if op == "HLIL_IF":
            for var in _vars_in(_first(node, "condition"), walker=self):
                self.if_condition_vars.add(var)
        elif op == "HLIL_RET":
            for role, child in _children(node):
                if role == "src":
                    self.return_vars.update(_vars_in(child, walker=self))
        elif op in _CALL_OPS:
            for role, child in _children(node):
                if role == "params":
                    self.argument_vars.update(_vars_in(child, walker=self))
        for _role, child in _children(node):
            self.collect_if_vars(child, depth + 1)

    def scan_gating(self, node: Any, depth: int = 0) -> None:
        """Record the variables and call sites gated by an ``if`` whose arms both fall through.

        When neither arm of the ``if`` exits (see :data:`_EXIT_OPS`), the deny outcome of the
        tested predicate does not stop the failure case: control rejoins and reaches whatever
        the predicate dominates after the ``if``.  The calls inside the arms are recorded apart,
        so a sink that runs only on one outcome is never counted as reached on the deny path.
        """
        if node is None or self.over_budget() or self.too_deep(depth):
            return
        self.nodes += 1
        if _op_name(node) == "HLIL_IF":
            true_b, false_b = _first(node, "true"), _first(node, "false")
            if not self._contains_exit(true_b) and not self._contains_exit(false_b):
                condition = _first(node, "condition")
                arms: Set[int] = set()
                self._call_addrs_in(true_b, arms)
                self._call_addrs_in(false_b, arms)
                for var in _vars_in(condition, walker=self):
                    self.weak_vars.add(var)
                    self.weak_var_arms.setdefault(var, set()).update(arms)
                tested: Set[int] = set()
                self._call_addrs_in(condition, tested)
                for addr in tested:
                    self.weak_calls.add(addr)
                    self.weak_call_arms.setdefault(addr, set()).update(arms)
        for _role, child in _children(node):
            self.scan_gating(child, depth + 1)

    def _contains_exit(self, node: Any, depth: int = 0) -> bool:
        """Whether ``node`` holds a statement that leaves the arm (see :data:`_EXIT_OPS`).

        Past the node budget (or on cancellation) the answer is ``True``: an arm that cannot be
        read is treated as stopping the failure case, which only under-reports.
        """
        if node is None or self.too_deep(depth):
            return False
        if self.over_budget():
            return True
        self.nodes += 1
        if _op_name(node) in _EXIT_OPS:
            return True
        for _role, child in _children(node):
            if self._contains_exit(child, depth + 1):
                return True
        return False

    def _call_addrs_in(self, node: Any, into: Set[int], depth: int = 0) -> None:
        if node is None or self.over_budget() or self.too_deep(depth):
            return
        self.nodes += 1
        if _op_name(node) in _CALL_OPS:
            addr = _address(node)
            if addr is not None:
                into.add(addr)
        for _role, child in _children(node):
            self._call_addrs_in(child, into, depth + 1)

    def prescan(self, node: Any, depth: int = 0) -> None:
        """Record predicate and sink sites and the return-value facts of each predicate."""
        if node is None or self.over_budget() or self.too_deep(depth):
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
            used, branched, to_caller, passed = self._return_facts(node)
            site["return_used"] = used
            site["return_branched"] = branched
            site["return_known"] = True
            site["return_to_caller"] = to_caller
            site["passed_to_callee"] = passed
            site["out_param_verdict"] = verdict_in_out_param(name)
            layout = state_action_layout(name)
            if layout is not None:
                site["takes_state_action"] = True
                value = self._state_action(addr, layout)
                if value is not None:
                    site["state_action"] = value
            self.pred_dest_var[addr] = _assigned_var(getattr(node, "parent", None))
        self.sites.setdefault(addr, site)

    def _state_action(self, addr: int, layout: Tuple[int, Any]) -> Optional[int]:
        """The ``dwStateAction`` a state-capable predicate at ``addr`` is called with, or None.

        Binary Ninja's dataflow supplies it: the structure argument must be a known stack-frame
        offset and the 32-bit stack slot at that offset plus the field offset must hold a constant
        at the call.  Anything else (a heap or caller-built structure, a value that differs by
        path, an unknown pointer size) is not proven and yields None, so the core keeps the call a
        possible check and says the role is undecided.
        """
        func = self.func
        if func is None:
            return None
        index, offsets = layout
        try:
            size = int(getattr(getattr(func, "arch", None), "address_size", 0) or 0)
            offset = offsets.get(size)
            if offset is None:
                return None
            pointer = func.get_parameter_at(addr, None, index)
            if _value_type(pointer) != "StackFrameOffset":
                return None
            content = func.get_stack_contents_at(addr, int(pointer.value) + offset, 4)
            if _value_type(content) not in ("ConstantValue", "ConstantPointerValue"):
                return None
            return int(content.value) & 0xFFFFFFFF
        except Exception:  # a dataflow query that fails proves nothing; never guess
            return None

    def _return_facts(self, node: Any) -> Tuple[bool, bool, bool, bool]:
        """Whether a predicate call's result is used, reaches a branch, goes to the caller, is passed on.

        The climb from the call stops at its statement boundary: an enclosing ``if`` whose arm
        merely contains the statement does not test the result.  The result is branched only
        when the call sits inside the condition operand of an ``if``, loop or ``switch``, or is
        stored in a variable an ``if`` tests.  A call that is itself a statement (a child of a
        block, an arm or a loop body) has its result discarded, except a tail call, whose result
        is the caller's.  The result goes to the caller when the call is a tail call, sits inside
        a ``return`` operand, or is stored in a variable a ``return`` reads; it is passed on when
        it sits inside another call's arguments or is stored in a variable passed to a call.
        """
        parent = getattr(node, "parent", None)
        used = parent is not None and _slot(parent, node) != "statement"
        branched = False
        to_caller = _op_name(node) == "HLIL_TAILCALL"
        passed = False
        dest_var = _assigned_var(parent)
        if dest_var is not None:
            branched = dest_var in self.if_condition_vars
            to_caller = to_caller or dest_var in self.return_vars
            passed = dest_var in self.argument_vars
        child, ancestor = node, parent
        depth = 0
        while ancestor is not None and depth <= MAX_DEPTH:
            slot = _slot(ancestor, child)
            if slot == "condition":
                branched = True
                break
            if slot == "statement":
                break
            op = _op_name(ancestor)
            if op == "HLIL_RET":
                to_caller = True
            elif op in _CALL_OPS:
                passed = True
                to_caller = to_caller or op == "HLIL_TAILCALL"
            child, ancestor = ancestor, getattr(ancestor, "parent", None)
            depth += 1
        return (used or branched, branched, to_caller, passed)

    def dominance_walk(self, node: Any, doms: Tuple[int, ...], depth: int = 0) -> Tuple[int, ...]:
        """Record dominance edges among sites; return the sites that always execute in ``node``."""
        if node is None or self.over_budget() or self.too_deep(depth):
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
    through (:meth:`_Walker.scan_gating`); then the sinks it dominates after that ``if`` are
    reachable on the deny path.  A sink inside an arm of the gating ``if`` runs only on one
    outcome of the test (normally the allow outcome), so it is left out.  The core intersects
    these with its own dominance relation, so a false edge here only adds a redundant check,
    never an unsound finding.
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
        var = walker.pred_dest_var.get(addr)
        in_arms = set(walker.weak_call_arms.get(addr, ()))
        if var is not None:
            in_arms |= walker.weak_var_arms.get(var, set())
        reaches = sorted(set(dominated_sinks.get(addr, [])) - in_arms)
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
    When a walk hits :data:`MAX_NODES`, :data:`MAX_DEPTH` or :data:`MAX_EDGES`, each cap is
    logged at warn level and the dict also carries a ``truncated`` list of notes, which the core
    keeps in the report so the verdict reads as a lower bound and is never ``clean``.
    """
    root = _hlil_root(func)
    walker = _Walker(bv, should_cancel, func)
    if root is None:
        return {"sites": [], "dominance": [], "deny_reach": []}
    walker.collect_if_vars(root)
    walker.nodes = 0
    walker.scan_gating(root)
    walker.nodes = 0
    walker.prescan(root)
    walker.nodes = 0
    walker.dominance_walk(root, ())
    notes: List[str] = []
    if walker.edges_capped:
        log("warn", f"dominance edges reached the cap of {MAX_EDGES}; the verdict is a lower bound")
        notes.append(f"High Level IL dominance edges (at least {MAX_EDGES}, analyzed {MAX_EDGES}); "
                     "the verdict is a lower bound")
    if walker.node_capped:
        notes.append(f"High Level IL nodes (at least {MAX_NODES}, analyzed {MAX_NODES} per walk); "
                     "the verdict is a lower bound")
        log("warn", f"High Level IL walk reached the cap of {MAX_NODES} nodes; the verdict is a lower bound")
    if walker.depth_capped:
        notes.append(f"High Level IL nesting depth (at least {MAX_DEPTH + 1}, analyzed {MAX_DEPTH}); "
                     "the verdict is a lower bound")
        log("warn", f"High Level IL walk reached the depth cap of {MAX_DEPTH}; the verdict is a lower bound")
    handler: Dict[str, Any] = {
        "sites": list(walker.sites.values()),
        "dominance": [list(pair) for pair in walker.dominance],
        "deny_reach": _deny_reach(walker),
    }
    if notes:
        handler["truncated"] = notes
    return handler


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
