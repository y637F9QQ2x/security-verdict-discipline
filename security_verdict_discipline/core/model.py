"""Plain data the core works on: predicate and sink sites, a handler and verdict rows.

The adapter turns Binary Ninja's High Level IL and dataflow into these classes; every
other core module reads only this module, so the whole pipeline runs, and is tested,
without Binary Ninja.

Each class validates its fields on construction: a value of the wrong type raises
``TypeError`` and one out of range raises ``ValueError``.  :func:`parse_handler` wraps both
as :class:`~.errors.ParseError` so that parsing untrusted input raises only that one error
type, truncates over-long lists to the documented caps (never silently) and records what it
cut in :attr:`Handler.truncated`.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, List, Mapping, Optional, Tuple

from .errors import ParseError

__all__ = (
    "FAMILIES",
    "FAMILY_ACCESS_CHECK",
    "FAMILY_IDENTITY_COMPARE",
    "FAMILY_PRIVILEGE_CHECK",
    "FAMILY_SIGNATURE_VERIFY",
    "FAMILY_STATUS_QUERY",
    "FAMILY_TOKEN_QUERY",
    "FAMILY_UNKNOWN",
    "KIND_PREDICATE",
    "KIND_SINK",
    "MAX_ADDRESS",
    "MAX_DENY",
    "MAX_DOMINANCE",
    "MAX_LABEL",
    "MAX_MESSAGE",
    "MAX_NOTES",
    "MAX_REACH",
    "MAX_ROWS",
    "MAX_SITES",
    "MAX_STATE_ACTION",
    "MAX_TOTAL_REACH",
    "MAX_WORK",
    "RETURN_BRANCHED",
    "RETURN_DISCARDED",
    "RETURN_DISCIPLINES",
    "RETURN_STORED",
    "RETURN_UNKNOWN",
    "SEVERITIES",
    "SEVERITY_BY_VERDICT",
    "SITE_KINDS",
    "VERDICTS",
    "VERDICT_RETURN_DISCARDED",
    "VERDICT_SINK_ON_DENY",
    "VERDICT_STORED_NOT_BRANCHED",
    "DenyReach",
    "Handler",
    "Report",
    "Site",
    "VerdictRow",
    "WorkBudget",
    "is_address",
    "is_bool",
    "is_int",
    "parse_handler",
)

# --------------------------------------------------------------------------- vocabulary

KIND_PREDICATE = "predicate"
"""A call to a security predicate whose return value states a verdict (access/verify/compare)."""
KIND_SINK = "sink"
"""A security-sensitive operation the predicate's verdict is meant to guard."""
SITE_KINDS: Tuple[str, ...] = (KIND_PREDICATE, KIND_SINK)

FAMILY_ACCESS_CHECK = "access-check"
FAMILY_PRIVILEGE_CHECK = "privilege-check"
FAMILY_SIGNATURE_VERIFY = "signature-verify"
FAMILY_IDENTITY_COMPARE = "identity-compare"
FAMILY_TOKEN_QUERY = "token-query"
FAMILY_STATUS_QUERY = "status-query"
FAMILY_UNKNOWN = "unknown"
"""A predicate the caller matched by heuristic without naming a specific family."""
FAMILIES: Tuple[str, ...] = (
    FAMILY_ACCESS_CHECK,
    FAMILY_PRIVILEGE_CHECK,
    FAMILY_SIGNATURE_VERIFY,
    FAMILY_IDENTITY_COMPARE,
    FAMILY_TOKEN_QUERY,
    FAMILY_STATUS_QUERY,
    FAMILY_UNKNOWN,
)

RETURN_DISCARDED = "discarded"
"""The predicate return value has no use at all: the call makes no decision."""
RETURN_STORED = "stored"
"""The return value is used (bound or passed on) but never reaches a branch condition."""
RETURN_BRANCHED = "branched"
"""The return value reaches a branch condition: the verdict can change control flow."""
RETURN_UNKNOWN = "unknown"
"""The return-value handling could not be determined, so no verdict is drawn from it."""
RETURN_DISCIPLINES: Tuple[str, ...] = (RETURN_DISCARDED, RETURN_STORED, RETURN_BRANCHED, RETURN_UNKNOWN)

VERDICT_RETURN_DISCARDED = "return-discarded"
VERDICT_SINK_ON_DENY = "sink-reached-on-deny-path"
VERDICT_STORED_NOT_BRANCHED = "return-stored-but-never-branched"
VERDICTS: Tuple[str, ...] = (
    VERDICT_SINK_ON_DENY,
    VERDICT_RETURN_DISCARDED,
    VERDICT_STORED_NOT_BRANCHED,
)

SEVERITIES: Tuple[str, ...] = ("high", "medium", "low")
SEVERITY_BY_VERDICT: Mapping[str, str] = MappingProxyType(
    {
        VERDICT_SINK_ON_DENY: "high",
        VERDICT_RETURN_DISCARDED: "high",
        VERDICT_STORED_NOT_BRANCHED: "medium",
    }
)

# --------------------------------------------------------------------------- limits

MAX_ADDRESS = (1 << 64) - 1
"""Addresses are 64-bit unsigned."""
MAX_SITES = 1 << 16
"""Most predicate and sink sites read from one handler; beyond this the report says 'at least N'."""
MAX_DOMINANCE = 1 << 20
"""Most dominance edges read from one handler."""
MAX_DENY = 1 << 16
"""Most deny-path facts (one per predicate) read from one handler."""
MAX_REACH = 1 << 16
"""Most addresses recorded in one predicate's deny-path reachable set."""
MAX_TOTAL_REACH = 1 << 20
"""Most deny-path reach addresses accepted across every fact of one handler.

The per-fact :data:`MAX_REACH` and per-handler :data:`MAX_DENY` caps each bound one factor,
but their product (up to ``MAX_DENY * MAX_REACH`` addresses) is far larger than the 256 MB
output ceiling and would materialize gigabytes while parsing.  This aggregate cap bounds the
total so parsing stays within the output ceiling; the excess is recorded in
:attr:`Handler.truncated` as 'at least N', never dropped silently.
"""
MAX_ROWS = 1 << 16
"""Most verdict rows one report holds; beyond this it keeps the most severe and says 'at least N'."""
MAX_LABEL = 256
"""Longest callee label accepted from outside."""
MAX_STATE_ACTION = (1 << 32) - 1
"""A ``dwStateAction`` value is a 32-bit DWORD."""
MAX_MESSAGE = 4096
"""Longest verdict-row message."""
MAX_NOTES = 1 << 8
"""Most caller-supplied truncation notes read from one handler (see :func:`parse_handler`)."""
MAX_WORK = 1 << 21
"""Ceiling on the dominance-reach expansion and the verdict walk one analysis performs.

The input-list caps bound each factor of the analysis but never their product, so a handler
within those caps could still drive a quadratic reachability expansion or a cubic
guarded-sink walk.  This is the functional per-input work bound: the walks spend from a
:class:`WorkBudget` and stop once it is exhausted, and the report records that the verdict is
a lower bound, rather than running for minutes or exhausting memory.
"""


class WorkBudget:
    """A mutable per-analysis cap on expensive operations, shared by the reach and verdict
    walks so one handler within the input caps cannot drive cubic or quadratic work.

    :meth:`spend` debits the budget and returns ``False`` once it is exhausted; callers stop
    iterating and the report notes that the verdict is a lower bound.  A budget is created
    per analysis, never at module scope, so the core keeps no mutable global state.
    """

    __slots__ = ("remaining", "exhausted")

    def __init__(self, limit: int = MAX_WORK) -> None:
        self.remaining = int(limit)
        self.exhausted = self.remaining <= 0

    def spend(self, amount: int = 1) -> bool:
        """Debit ``amount`` units; return whether work may continue (``False`` once spent)."""
        if self.exhausted:
            return False
        self.remaining -= amount
        if self.remaining <= 0:
            self.exhausted = True
            return False
        return True


def is_int(value: object) -> bool:
    """True for ``int`` values that are not ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_bool(value: object) -> bool:
    return isinstance(value, bool)


def is_address(value: object) -> bool:
    return is_int(value) and 0 <= value <= MAX_ADDRESS  # type: ignore[operator]


def _check_address(value: object, what: str) -> int:
    if not is_address(value):
        raise ValueError(f"{what} must be an integer address from 0 to {MAX_ADDRESS}")
    return int(value)  # type: ignore[arg-type]


def _check_label(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("label must be a str")
    if len(value) > MAX_LABEL or any(ch in value for ch in "\x00\r\n"):
        raise ValueError(f"label must be a single line of at most {MAX_LABEL} characters")
    return value


def _check_bool(value: object, what: str) -> bool:
    if not is_bool(value):
        raise TypeError(f"{what} must be a bool")
    return value  # type: ignore[return-value]


# --------------------------------------------------------------------------- facts


@dataclass(frozen=True)
class Site:
    """One call site the caller found in the handler.

    ``kind`` is :data:`KIND_PREDICATE` or :data:`KIND_SINK`.  For a predicate, ``family``
    names its curated family and ``return_used`` / ``return_branched`` / ``return_known`` are
    the SSA return-value facts the caller gathered: whether the return has any use, whether a
    use reaches a branch condition, and whether the handling could be determined at all.
    ``label`` is an optional human-readable name of the callee.  The return facts are ignored
    for a sink.

    Optional facts about where the result goes and what the call is (each defaults to the 1.0.1
    reading, so a caller that does not supply them gets the same verdict as before):
    ``return_to_caller`` - the result, or a value computed from it, is returned to the caller
    (a ``return`` or a tail call), so the caller enforces it; ``passed_to_callee`` - the result is
    passed as an argument to another call; ``out_param_verdict`` - the callee delivers its verdict
    through an out parameter, so its return value only reports whether the call ran;
    ``takes_state_action`` - the callee can be a state call that has no verdict (WinVerifyTrust);
    ``state_action`` - for such a callee, the proven ``dwStateAction`` value, or ``None`` when it
    was not proven.
    """

    kind: str
    addr: int
    family: str = FAMILY_UNKNOWN
    return_used: bool = True
    return_branched: bool = True
    return_known: bool = True
    label: str = ""
    return_to_caller: bool = False
    passed_to_callee: bool = False
    out_param_verdict: bool = False
    takes_state_action: bool = False
    state_action: Optional[int] = None

    def __post_init__(self) -> None:
        if self.kind not in SITE_KINDS:
            raise ValueError(f"kind must be one of {', '.join(SITE_KINDS)}")
        object.__setattr__(self, "addr", _check_address(self.addr, "addr"))
        if self.family not in FAMILIES:
            raise ValueError(f"family must be one of {', '.join(FAMILIES)}")
        _check_bool(self.return_used, "return_used")
        _check_bool(self.return_branched, "return_branched")
        _check_bool(self.return_known, "return_known")
        object.__setattr__(self, "label", _check_label(self.label))
        for name in ("return_to_caller", "passed_to_callee", "out_param_verdict", "takes_state_action"):
            _check_bool(getattr(self, name), name)
        if self.state_action is not None and not (is_int(self.state_action) and 0 <= self.state_action <= MAX_STATE_ACTION):
            raise ValueError(f"state_action must be None or an integer from 0 to {MAX_STATE_ACTION}")


@dataclass(frozen=True)
class DenyReach:
    """The addresses reachable on the deny or error path of the predicate at ``predicate``.

    The caller computes these from the branch that tests the predicate return: the set of
    addresses control can reach on the edge where the predicate reported denial or failure.
    A sink in this set is still reachable although the check failed.
    """

    predicate: int
    reaches: Tuple[int, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "predicate", _check_address(self.predicate, "predicate"))
        if not isinstance(self.reaches, tuple):
            raise TypeError("reaches must be a tuple of addresses")
        object.__setattr__(self, "reaches", tuple(_check_address(a, "reaches") for a in self.reaches))


@dataclass(frozen=True)
class Handler:
    """The facts for one handler: its sites, the dominance relation and the deny-path facts.

    ``dominance`` holds ``(a, b)`` pairs meaning address ``a`` dominates address ``b`` (every
    path that reaches ``b`` passes through ``a`` first).  ``deny_reach`` holds the deny-path
    reachable set of each predicate.  ``truncated`` names any input list a cap shortened, so
    the report can say 'at least N'.
    """

    sites: Tuple[Site, ...] = ()
    dominance: Tuple[Tuple[int, int], ...] = ()
    deny_reach: Tuple[DenyReach, ...] = ()
    truncated: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.sites, tuple) or not all(isinstance(s, Site) for s in self.sites):
            raise TypeError("sites must be a tuple of Site")
        if not isinstance(self.dominance, tuple):
            raise TypeError("dominance must be a tuple")
        for pair in self.dominance:
            if not (isinstance(pair, tuple) and len(pair) == 2 and all(is_address(x) for x in pair)):
                raise TypeError("dominance entries must be (address, address) pairs")
        if not isinstance(self.deny_reach, tuple) or not all(isinstance(d, DenyReach) for d in self.deny_reach):
            raise TypeError("deny_reach must be a tuple of DenyReach")
        if not isinstance(self.truncated, tuple) or not all(isinstance(t, str) for t in self.truncated):
            raise TypeError("truncated must be a tuple of str")

    def of_kind(self, kind: str) -> Tuple[Site, ...]:
        """Every site of ``kind``, in input order."""
        return tuple(site for site in self.sites if site.kind == kind)


@dataclass(frozen=True)
class VerdictRow:
    """One finding of the taxonomy, naming the predicate (and sink) it relates.

    ``predicate`` and ``sink`` are the addresses the finding joins (either may be ``None``).
    ``family`` is the predicate family, or ``""`` when not applicable.  ``message`` is a
    single-line explanation.
    """

    category: str
    severity: str
    message: str
    family: str = ""
    predicate: Optional[int] = None
    sink: Optional[int] = None

    def __post_init__(self) -> None:
        if self.category not in VERDICTS:
            raise ValueError(f"category must be one of {', '.join(VERDICTS)}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
        if not isinstance(self.message, str):
            raise TypeError("message must be a str")
        if not self.message or len(self.message) > MAX_MESSAGE or any(ch in self.message for ch in "\x00\r\n"):
            raise ValueError(f"message must be a single line of 1 to {MAX_MESSAGE} characters")
        if self.family != "" and self.family not in FAMILIES:
            raise ValueError("family must be a known family or an empty string")
        for name in ("predicate", "sink"):
            value = getattr(self, name)
            if value is not None and not is_address(value):
                raise ValueError(f"{name} must be None or an address")

    def sort_key(self) -> Tuple[int, int, int, int]:
        """Order rows by severity (high first), then verdict, then the addresses named."""
        return (
            SEVERITIES.index(self.severity),
            VERDICTS.index(self.category),
            self.predicate if self.predicate is not None else -1,
            self.sink if self.sink is not None else -1,
        )


@dataclass(frozen=True)
class Report:
    """The verdict rows for a handler plus the counts and any truncation notes.

    ``clean`` is ``True`` only for a *complete* analysis that found nothing: no verdict rows
    AND no truncation note.  A truncated analysis (parse caps hit, the work budget exhausted or
    verdict rows dropped) is never ``clean`` even when it reported zero rows, so a consumer that
    keys on ``clean`` to mean 'safe' is not misled by an incomplete verdict; inspect
    :attr:`truncated` for why it is a lower bound.

    ``undecided`` holds one line per predicate whose handling the facts cannot settle (each line
    says ``undecided, because ...``), for example a predicate that delivers its verdict through an
    out parameter.  Such a predicate yields no row, and a report with an undecided line is not
    ``clean`` either.
    """

    rows: Tuple[VerdictRow, ...] = ()
    predicate_count: int = 0
    sink_count: int = 0
    dominance_count: int = 0
    deny_reach_count: int = 0
    truncated: Tuple[str, ...] = ()
    clean: bool = False
    undecided: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.rows, tuple) or not all(isinstance(r, VerdictRow) for r in self.rows):
            raise TypeError("rows must be a tuple of VerdictRow")
        for name in ("predicate_count", "sink_count", "dominance_count", "deny_reach_count"):
            value = getattr(self, name)
            if not is_int(value) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.truncated, tuple) or not all(isinstance(t, str) for t in self.truncated):
            raise TypeError("truncated must be a tuple of str")
        if not isinstance(self.undecided, tuple) or not all(isinstance(t, str) for t in self.undecided):
            raise TypeError("undecided must be a tuple of str")
        if not is_bool(self.clean):
            raise TypeError("clean must be a bool")

    def by_category(self) -> Mapping[str, int]:
        """How many rows each verdict category has (every category present, even at zero)."""
        counts = dict.fromkeys(VERDICTS, 0)
        for row in self.rows:
            counts[row.category] += 1
        return MappingProxyType(counts)


# --------------------------------------------------------------------------- parsing

_SITE_OPTIONAL = (
    "family",
    "return_used",
    "return_branched",
    "return_known",
    "label",
    "return_to_caller",
    "passed_to_callee",
    "out_param_verdict",
    "takes_state_action",
    "state_action",
)
_SITE_FIELDS = frozenset(("kind", "addr") + _SITE_OPTIONAL)
_DENY_FIELDS = frozenset({"predicate", "reaches"})
_HANDLER_FIELDS = frozenset({"sites", "dominance", "deny_reach", "truncated"})


def _field_list(keys: object) -> str:
    """The unknown keys of a mapping as text; a non-str key is shown by its ``repr``.

    Mapping keys need not be strings (bn-orchestrator-mcp passes plain dicts, not only JSON), and
    joining or sorting mixed key types would raise ``TypeError`` instead of :class:`ParseError`.
    """
    return ", ".join(sorted(key if isinstance(key, str) else repr(key) for key in keys))  # type: ignore[union-attr]


def _require_mapping(value: object, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ParseError(f"must be an object, not {type(value).__name__}", where)
    return value


def _parse_site(raw: object, where: str) -> Site:
    data = _require_mapping(raw, where)
    unknown = set(data) - _SITE_FIELDS
    if unknown:
        raise ParseError(f"unknown field(s) {_field_list(unknown)}", where)
    if "kind" not in data:
        raise ParseError("missing 'kind'", where)
    if "addr" not in data:
        raise ParseError("missing 'addr'", where)
    kwargs = {"kind": data["kind"], "addr": data["addr"]}
    for name in _SITE_OPTIONAL:
        if name in data:
            kwargs[name] = data[name]
    try:
        return Site(**kwargs)
    except (TypeError, ValueError) as exc:
        raise ParseError(str(exc), where) from exc


def _parse_pair(raw: object, where: str) -> Tuple[int, int]:
    if not (isinstance(raw, (list, tuple)) and len(raw) == 2):
        raise ParseError("must be a [dominator, dominated] pair", where)
    first, second = raw
    if not is_address(first) or not is_address(second):
        raise ParseError("both entries must be integer addresses", where)
    return int(first), int(second)


def _parse_deny(raw: object, where: str, truncated: List[str], aggregate: Dict[str, int]) -> DenyReach:
    data = _require_mapping(raw, where)
    unknown = set(data) - _DENY_FIELDS
    if unknown:
        raise ParseError(f"unknown field(s) {_field_list(unknown)}", where)
    if "predicate" not in data:
        raise ParseError("missing 'predicate'", where)
    reaches_raw = data.get("reaches", [])
    if not isinstance(reaches_raw, (list, tuple)):
        raise ParseError(f"reaches must be a list, not {type(reaches_raw).__name__}", f"{where}.reaches")
    reaches = list(reaches_raw)
    if len(reaches) > MAX_REACH:
        truncated.append(f"{where}.reaches (at least {len(reaches)}, analyzed {MAX_REACH})")
        reaches = reaches[:MAX_REACH]
    aggregate["requested"] += len(reaches)
    if len(reaches) > aggregate["remaining"]:
        reaches = reaches[: aggregate["remaining"]]
        aggregate["capped"] = 1
    aggregate["remaining"] -= len(reaches)
    try:
        return DenyReach(predicate=data["predicate"], reaches=tuple(reaches))
    except (TypeError, ValueError) as exc:
        raise ParseError(str(exc), where) from exc


def _bounded(items: object, cap: int, where: str) -> Tuple[list, Optional[str]]:
    """``items`` as a list truncated to ``cap``, with a note when it was longer (never silent)."""
    if not isinstance(items, (list, tuple)):
        raise ParseError(f"must be a list, not {type(items).__name__}", where)
    sequence = list(items)
    if len(sequence) > cap:
        return sequence[:cap], f"{where} (at least {len(sequence)}, analyzed {cap})"
    return sequence, None


def _parse_notes(raw: object, truncated: List[str]) -> None:
    """Append the caller's own truncation notes (for example an adapter walk cap) to ``truncated``."""
    notes, note = _bounded(raw, MAX_NOTES, "truncated")
    for index, item in enumerate(notes):
        where = f"truncated[{index}]"
        if not isinstance(item, str):
            raise ParseError(f"must be a str, not {type(item).__name__}", where)
        if not item or len(item) > MAX_MESSAGE or any(ch in item for ch in "\x00\r\n"):
            raise ParseError(f"must be a single line of 1 to {MAX_MESSAGE} characters", where)
        truncated.append(item)
    if note:
        truncated.append(note)


def parse_handler(raw: object) -> Handler:
    """Validate and normalize the supplied handler facts into a :class:`Handler`.

    Raises :class:`~.errors.ParseError` on any malformed input.  Over-long lists are truncated
    to the documented caps and recorded in :attr:`Handler.truncated` (never dropped silently).
    Missing ``sites``, ``dominance`` or ``deny_reach`` default to empty.  An optional
    ``truncated`` list of single-line notes lets the caller report its own caps (for example a
    walk that stopped at a node or depth limit); they are kept in :attr:`Handler.truncated`, so
    such a report is never ``clean``.
    """
    data = _require_mapping(raw, "handler")
    unknown = set(data) - _HANDLER_FIELDS
    if unknown:
        raise ParseError(f"unknown field(s) {_field_list(unknown)}", "handler")
    truncated: List[str] = []
    if "truncated" in data:
        _parse_notes(data["truncated"], truncated)

    sites_raw, note = _bounded(data.get("sites", []), MAX_SITES, "sites")
    if note:
        truncated.append(note)
    sites = tuple(_parse_site(item, f"sites[{index}]") for index, item in enumerate(sites_raw))

    dominance_raw, note = _bounded(data.get("dominance", []), MAX_DOMINANCE, "dominance")
    if note:
        truncated.append(note)
    dominance = tuple(_parse_pair(item, f"dominance[{index}]") for index, item in enumerate(dominance_raw))

    deny_raw, note = _bounded(data.get("deny_reach", []), MAX_DENY, "deny_reach")
    if note:
        truncated.append(note)
    aggregate = {"remaining": MAX_TOTAL_REACH, "requested": 0, "capped": 0}
    deny_reach = tuple(
        _parse_deny(item, f"deny_reach[{index}]", truncated, aggregate) for index, item in enumerate(deny_raw)
    )
    if aggregate["capped"]:
        truncated.append(
            f"deny_reach reach addresses (at least {aggregate['requested']}, analyzed {MAX_TOTAL_REACH})"
        )

    try:
        return Handler(sites=sites, dominance=dominance, deny_reach=deny_reach, truncated=tuple(truncated))
    except (TypeError, ValueError) as exc:  # pragma: no cover - the parts were validated above
        raise ParseError(str(exc), "handler") from exc
