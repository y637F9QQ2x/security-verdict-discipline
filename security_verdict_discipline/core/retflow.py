"""Return-value discipline of a security predicate: SSA def/use plus branch detection.

The caller supplies, for each predicate call, three SSA facts gathered from Binary Ninja:
whether the return value has any use, whether a use reaches a branch condition, and whether
the handling could be determined at all.  :func:`discipline` turns those facts into one of
the return-discipline states, and :func:`return_verdict` turns a bad state into a verdict row:

* no use at all  -> ``discarded`` -> a :data:`~.model.VERDICT_RETURN_DISCARDED` row;
* used but never branched -> ``stored`` -> a :data:`~.model.VERDICT_STORED_NOT_BRANCHED` row;
* reaches a branch -> ``branched`` -> no finding (the verdict can change control flow);
* undeterminable -> ``unknown`` -> no finding (the core never guesses).

A branch implies a use, so ``return_branched`` wins over ``return_used`` when both are set.
A result returned to the caller or passed to another call is a use as well.

A discarded or unbranched result is a finding only when that result is the verdict and this
function is the one that should act on it.  So no row is drawn when:

* the call is a proven state call (WinVerifyTrust with a ``dwStateAction`` of
  :data:`~.predicates.VERDICTLESS_STATE_ACTIONS`): it has no verdict to check;
* the result is returned to the caller (a ``return`` or a tail call): the caller enforces it;
* the callee delivers its verdict through an out parameter, so its return value alone cannot show
  the verdict is ignored: :func:`undecided_reason` says so instead of guessing;
* an unbranched result is passed to another call, which may be the one that acts on it: also
  undecided.

A discarded WinVerifyTrust result whose ``dwStateAction`` was not proven stays a finding (it may
be a check), and its message says the call's role is undecided and why.
"""

from __future__ import annotations

from typing import Optional

from .model import (
    FAMILY_UNKNOWN,
    RETURN_BRANCHED,
    RETURN_DISCARDED,
    RETURN_STORED,
    RETURN_UNKNOWN,
    SEVERITY_BY_VERDICT,
    VERDICT_RETURN_DISCARDED,
    VERDICT_STORED_NOT_BRANCHED,
    Site,
    VerdictRow,
)
from .predicates import VERDICTLESS_STATE_ACTIONS

__all__ = ("discipline", "discipline_from_flags", "is_state_call", "return_verdict", "undecided_reason")


def discipline_from_flags(return_used: bool, return_branched: bool, return_known: bool = True) -> str:
    """The return-discipline state for the raw SSA flags.

    ``return_known`` False yields ``unknown`` regardless of the other flags; otherwise a value
    that reaches a branch is ``branched``, one with a use but no branch is ``stored``, and one
    with no use is ``discarded``.
    """
    if not return_known:
        return RETURN_UNKNOWN
    if return_branched:
        return RETURN_BRANCHED
    if return_used:
        return RETURN_STORED
    return RETURN_DISCARDED


def discipline(site: Site) -> str:
    """The return-discipline state of a predicate ``site`` (see :func:`discipline_from_flags`).

    A result returned to the caller or passed to another call counts as used.
    """
    used = site.return_used or site.return_to_caller or site.passed_to_callee
    return discipline_from_flags(used, site.return_branched, site.return_known)


def is_state_call(site: Site) -> bool:
    """Whether ``site`` is a proven state call with no verdict (see :data:`VERDICTLESS_STATE_ACTIONS`)."""
    return site.takes_state_action and site.state_action in VERDICTLESS_STATE_ACTIONS


def _settled_elsewhere(site: Site, state: str) -> bool:
    """Whether the verdict of ``site`` is not this function's to act on, or there is no verdict."""
    if state not in (RETURN_DISCARDED, RETURN_STORED):
        return True
    return is_state_call(site) or site.return_to_caller


def undecided_reason(site: Site) -> Optional[str]:
    """One ``undecided, because ...`` line for a predicate the facts cannot settle, else None.

    Such a predicate gets no row from :func:`return_verdict`; the line says why, so the gap is
    visible instead of being reported as a finding or as clean.
    """
    state = discipline(site)
    if _settled_elsewhere(site, state):
        return None
    how = "discarded" if state == RETURN_DISCARDED else "never branched on"
    if site.out_param_verdict:
        return (
            f"{_label(site)}: undecided, because this API delivers its verdict through an out parameter, "
            f"which the supplied facts do not follow; its return value ({how}) only reports whether the "
            "call ran"
        )
    if state == RETURN_STORED and site.passed_to_callee:
        return (
            f"{_label(site)}: undecided, because the result is passed to another call, and whether that "
            "call acts on it lies outside this function"
        )
    return None


def _label(site: Site) -> str:
    """``SeAccessCheck at 0x...`` when a label is known, else just the address."""
    return f"{site.label} at {site.addr:#x}" if site.label else f"the call at {site.addr:#x}"


def _family_text(site: Site) -> str:
    if site.family and site.family != FAMILY_UNKNOWN:
        return f"{site.family} predicate"
    return "security predicate"


def return_verdict(site: Site) -> Optional[VerdictRow]:
    """The return-discipline verdict row for a predicate ``site``, or ``None`` when it is clean.

    Only ``discarded`` and ``stored`` produce a row; ``branched`` and ``unknown`` return
    ``None``.  The severity is taken from :data:`~.model.SEVERITY_BY_VERDICT`.
    """
    state = discipline(site)
    if _settled_elsewhere(site, state) or undecided_reason(site) is not None:
        return None
    if state == RETURN_DISCARDED:
        category = VERDICT_RETURN_DISCARDED
        message = (
            f"the result of {_label(site)} ({_family_text(site)}) is discarded; the call makes "
            "no decision, so execution continues as if the check had passed"
        )
        if site.takes_state_action and site.state_action is None:
            message += (
                "; whether this call is a check or a state call (dwStateAction CLOSE or AUTO_CACHE_FLUSH, "
                "which has no verdict) is undecided, because its dwStateAction value was not proven"
            )
    else:  # RETURN_STORED: _settled_elsewhere returned early for every other state
        category = VERDICT_STORED_NOT_BRANCHED
        message = (
            f"the result of {_label(site)} ({_family_text(site)}) is stored but never tested by "
            "a branch, so the verdict changes no control flow"
        )
    return VerdictRow(
        category=category,
        severity=SEVERITY_BY_VERDICT[category],
        message=message,
        family=site.family,
        predicate=site.addr,
    )
