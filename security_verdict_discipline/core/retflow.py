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

__all__ = ("discipline", "discipline_from_flags", "return_verdict")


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
    """The return-discipline state of a predicate ``site`` (see :func:`discipline_from_flags`)."""
    return discipline_from_flags(site.return_used, site.return_branched, site.return_known)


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
    if state == RETURN_DISCARDED:
        category = VERDICT_RETURN_DISCARDED
        message = (
            f"the result of {_label(site)} ({_family_text(site)}) is discarded; the call makes "
            "no decision, so execution continues as if the check had passed"
        )
    elif state == RETURN_STORED:
        category = VERDICT_STORED_NOT_BRANCHED
        message = (
            f"the result of {_label(site)} ({_family_text(site)}) is stored but never tested by "
            "a branch, so the verdict changes no control flow"
        )
    else:
        return None
    return VerdictRow(
        category=category,
        severity=SEVERITY_BY_VERDICT[category],
        message=message,
        family=site.family,
        predicate=site.addr,
    )
