"""The predicate-family catalog and the impersonation carve-out."""

from __future__ import annotations

import pytest

from security_verdict_discipline.core.model import (
    FAMILY_ACCESS_CHECK,
    FAMILY_IDENTITY_COMPARE,
    FAMILY_PRIVILEGE_CHECK,
    FAMILY_SIGNATURE_VERIFY,
    FAMILY_STATUS_QUERY,
    FAMILY_TOKEN_QUERY,
)
from security_verdict_discipline.core.predicates import (
    FAMILY_NAMES,
    IMPERSONATION_NAMES,
    classify_name,
    is_impersonation,
    normalize,
)


def test_normalize_strips_decoration():
    assert normalize("__imp_SeAccessCheck") == "seaccesscheck"
    assert normalize("advapi32.dll!AuthzAccessCheck") == "authzaccesscheck"
    assert normalize("Ns::EqualSid") == "equalsid"
    assert normalize("hint_GetTokenInformation") == "gettokeninformation"
    assert normalize(None) == ""


@pytest.mark.parametrize(
    "name, family",
    [
        ("SeAccessCheck", FAMILY_ACCESS_CHECK),
        ("AuthzAccessCheck", FAMILY_ACCESS_CHECK),
        ("AccessCheckByType", FAMILY_ACCESS_CHECK),
        ("SePrivilegeCheck", FAMILY_PRIVILEGE_CHECK),
        ("WinVerifyTrust", FAMILY_SIGNATURE_VERIFY),
        ("BCryptVerifySignature", FAMILY_SIGNATURE_VERIFY),
        ("EqualSid", FAMILY_IDENTITY_COMPARE),
        ("CheckTokenMembership", FAMILY_IDENTITY_COMPARE),
        ("GetTokenInformation", FAMILY_TOKEN_QUERY),
        ("NtQuerySecurityObject", FAMILY_STATUS_QUERY),
    ],
)
def test_classify_name_maps_each_family(name, family):
    assert classify_name(name) == family


def test_classify_name_unknown_returns_none():
    assert classify_name("printf") is None
    assert classify_name("") is None
    assert classify_name(None) is None


@pytest.mark.parametrize(
    "name",
    ["RpcImpersonateClient", "CoImpersonateClient", "ImpersonateClient", "ImpersonateLoggedOnUser",
     "RpcRevertToSelf", "CoRevertToSelf", "SetThreadToken"],
)
def test_impersonation_apis_are_carved_out(name):
    assert is_impersonation(name) is True
    assert classify_name(name) is None


def test_impersonation_names_are_disjoint_from_every_family():
    for _family, names in FAMILY_NAMES:
        assert not (names & IMPERSONATION_NAMES)


def test_families_are_internally_disjoint():
    seen: set = set()
    for _family, names in FAMILY_NAMES:
        assert not (names & seen), "a name appears in two families"
        seen |= names
