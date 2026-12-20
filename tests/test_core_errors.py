"""The error hierarchy."""

from __future__ import annotations

import pytest

from security_verdict_discipline.core.errors import LimitError, ParseError, SecurityVerdictDisciplineError


def test_parse_error_is_a_value_error():
    assert issubclass(ParseError, ValueError)
    assert issubclass(ParseError, SecurityVerdictDisciplineError)


def test_limit_error_is_a_parse_error():
    assert issubclass(LimitError, ParseError)


def test_parse_error_without_where():
    exc = ParseError("bad input")
    assert str(exc) == "bad input"
    assert exc.where is None and exc.reason == "bad input"


def test_parse_error_with_where():
    exc = ParseError("missing field", where="sites[2]")
    assert str(exc) == "sites[2]: missing field"
    assert exc.where == "sites[2]" and exc.reason == "missing field"


def test_errors_can_be_raised_and_caught():
    with pytest.raises(SecurityVerdictDisciplineError):
        raise LimitError("too many")
