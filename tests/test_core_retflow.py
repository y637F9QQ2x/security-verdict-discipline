"""Return-value discipline classification and the per-predicate verdict rows."""

from __future__ import annotations

from security_verdict_discipline.core.model import (
    FAMILY_ACCESS_CHECK,
    KIND_PREDICATE,
    RETURN_BRANCHED,
    RETURN_DISCARDED,
    RETURN_STORED,
    RETURN_UNKNOWN,
    VERDICT_RETURN_DISCARDED,
    VERDICT_STORED_NOT_BRANCHED,
    Site,
)
from security_verdict_discipline.core.retflow import discipline, discipline_from_flags, return_verdict


def _pred(**kwargs):
    base = {"kind": KIND_PREDICATE, "addr": 0x10, "family": FAMILY_ACCESS_CHECK, "label": "SeAccessCheck"}
    base.update(kwargs)
    return Site(**base)


def test_discipline_from_flags():
    assert discipline_from_flags(False, False) == RETURN_DISCARDED
    assert discipline_from_flags(True, False) == RETURN_STORED
    assert discipline_from_flags(True, True) == RETURN_BRANCHED
    assert discipline_from_flags(False, True) == RETURN_BRANCHED  # branch implies use
    assert discipline_from_flags(True, True, False) == RETURN_UNKNOWN


def test_discipline_of_site():
    assert discipline(_pred(return_used=False, return_branched=False)) == RETURN_DISCARDED
    assert discipline(_pred(return_used=True, return_branched=False)) == RETURN_STORED
    assert discipline(_pred(return_used=True, return_branched=True)) == RETURN_BRANCHED


def test_return_verdict_discarded():
    row = return_verdict(_pred(return_used=False, return_branched=False))
    assert row is not None and row.category == VERDICT_RETURN_DISCARDED
    assert row.severity == "high" and row.predicate == 0x10 and row.family == FAMILY_ACCESS_CHECK
    assert "SeAccessCheck" in row.message and "discarded" in row.message


def test_return_verdict_stored():
    row = return_verdict(_pred(return_used=True, return_branched=False))
    assert row is not None and row.category == VERDICT_STORED_NOT_BRANCHED and row.severity == "medium"


def test_return_verdict_clean_when_branched_or_unknown():
    assert return_verdict(_pred(return_used=True, return_branched=True)) is None
    assert return_verdict(_pred(return_known=False)) is None


def test_return_verdict_uses_generic_text_without_label_or_family():
    from security_verdict_discipline.core.model import FAMILY_UNKNOWN

    row = return_verdict(Site(kind=KIND_PREDICATE, addr=0x40, family=FAMILY_UNKNOWN, return_used=False, return_branched=False))
    assert row is not None and "the call at 0x40" in row.message and "security predicate" in row.message
