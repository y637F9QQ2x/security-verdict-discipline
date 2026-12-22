"""The curated security-predicate family catalog, with the impersonation APIs carved out.

A security predicate is a call whose return value states a security verdict: an access
check, a privilege check, a signature or hash verification, a SID or token comparison, a
token-information query or a security-status query.  :func:`classify_name` maps a callee
name to the family it belongs to, or ``None`` when the name is not a tracked predicate.

The impersonation and revert APIs (RpcImpersonateClient, CoImpersonateClient,
IServerSecurity::ImpersonateClient, ImpersonateLoggedOnUser, RpcRevertToSelf and the rest)
are EXPLICITLY EXCLUDED here: their return-value discipline is owned by the separate
impersonation-discipline analysis, and this catalog carves them out so the two never report
the same site.  :func:`is_impersonation` exposes the carve-out for callers and tests.

This module is pure data and pure functions; it keeps no mutable state.
"""

from __future__ import annotations

from typing import Optional, Tuple

from .model import (
    FAMILY_ACCESS_CHECK,
    FAMILY_IDENTITY_COMPARE,
    FAMILY_PRIVILEGE_CHECK,
    FAMILY_SIGNATURE_VERIFY,
    FAMILY_STATUS_QUERY,
    FAMILY_TOKEN_QUERY,
)

__all__ = ("FAMILY_NAMES", "IMPERSONATION_NAMES", "classify_name", "is_impersonation", "normalize")

#: Impersonation and revert APIs, excluded from every family (owned by impersonation-discipline).
IMPERSONATION_NAMES = frozenset(
    {
        "rpcimpersonateclient",
        "rpcimpersonateclient2",
        "i_rpcimpersonateclient",
        "coimpersonateclient",
        "coimpersonateclient2",
        "impersonateclient",
        "impersonateloggedonuser",
        "impersonatenamedpipeclient",
        "impersonateanonymoustoken",
        "impersonateself",
        "rpcreverttoself",
        "rpcreverttoselfex",
        "i_rpcreverttoself",
        "coreverttoself",
        "reverttoself",
        "setthreadtoken",
    }
)

_ACCESS_CHECK = frozenset(
    {
        "seaccesscheck",
        "sefastaccesscheck",
        "seaccesscheckfromstate",
        "seaccesscheckfromstateex",
        "ntaccesscheck",
        "ntaccesscheckbytype",
        "ntaccesscheckbytyperesultlist",
        "ntaccesscheckandauditalarm",
        "accesscheck",
        "accesscheckbytype",
        "accesscheckbytyperesultlist",
        "accesscheckandauditalarmw",
        "accesscheckbytyperesultlistandauditalarmw",
        "authzaccesscheck",
    }
)

_PRIVILEGE_CHECK = frozenset(
    {
        "seprivilegecheck",
        "sesingleprivilegecheck",
        "privilegecheck",
        "ntprivilegecheck",
        "rtlareallaccessesgranted",
        "rtlareanyaccessesgranted",
    }
)

_SIGNATURE_VERIFY = frozenset(
    {
        "winverifytrust",
        "winverifytrustex",
        "cryptverifysignature",
        "cryptverifysignaturew",
        "cryptverifysignaturea",
        "bcryptverifysignature",
        "ncryptverifysignature",
        "cryptverifymessagesignature",
        "cryptverifydetachedmessagesignature",
        "cryptverifycertificatesignature",
        "cryptverifycertificatesignatureex",
        "certverifycertificatechainpolicy",
        "certverifytimevalidity",
    }
)

_IDENTITY_COMPARE = frozenset(
    {
        "equalsid",
        "rtlequalsid",
        "equalprefixsid",
        "rtlequalprefixsid",
        "equaldomainsid",
        "rtlequaldomainsid",
        "checktokenmembership",
        "checktokenmembershipex",
        "rtlchecktokenmembershipex",
        "setokenisadmin",
    }
)

_TOKEN_QUERY = frozenset(
    {
        "gettokeninformation",
        "ntqueryinformationtoken",
        "zwqueryinformationtoken",
        "sequeryinformationtoken",
    }
)

_STATUS_QUERY = frozenset(
    {
        "ntquerysecurityobject",
        "zwquerysecurityobject",
        "sequerysecuritydescriptorinfo",
        "getsecurityinfo",
        "getnamedsecurityinfow",
        "getnamedsecurityinfoa",
        "getkernelobjectsecurity",
        "getfilesecurityw",
        "getuserobjectsecurity",
    }
)

#: Each family paired with its curated name set, in reporting order.
FAMILY_NAMES: Tuple[Tuple[str, frozenset], ...] = (
    (FAMILY_ACCESS_CHECK, _ACCESS_CHECK),
    (FAMILY_PRIVILEGE_CHECK, _PRIVILEGE_CHECK),
    (FAMILY_SIGNATURE_VERIFY, _SIGNATURE_VERIFY),
    (FAMILY_IDENTITY_COMPARE, _IDENTITY_COMPARE),
    (FAMILY_TOKEN_QUERY, _TOKEN_QUERY),
    (FAMILY_STATUS_QUERY, _STATUS_QUERY),
)


def normalize(name: object) -> str:
    """A callee name reduced to its bare identifier, lowercased.

    ``combase.dll!CoImpersonateClient`` -> ``coimpersonateclient``;
    ``__imp_SeAccessCheck`` -> ``seaccesscheck``; ``Ns::EqualSid`` -> ``equalsid``.  An x86
    ``@`` decoration keeps the identifier before it: ``_SeAccessCheck@40`` (stdcall) and
    ``@Fn@8`` (fastcall) -> ``seaccesscheck`` and ``fn``.
    """
    text = str(name or "")
    for sep in ("::", "!"):
        text = text.split(sep)[-1]
    text = text.strip().lstrip("@").split("@")[0]
    text = text.strip().lstrip("_")
    while text.startswith(("imp_", "hint_")):
        text = text.split("_", 1)[1].lstrip("_")
    return text.lower()


def is_impersonation(name: object) -> bool:
    """Whether ``name`` is an impersonation or revert API (carved out of every family)."""
    return normalize(name) in IMPERSONATION_NAMES


def classify_name(name: object) -> Optional[str]:
    """The security-predicate family of ``name``, or ``None`` when it is not a tracked predicate.

    An impersonation or revert API always returns ``None`` (it is carved out), even if a future
    family set were to list the same bare name.
    """
    bare = normalize(name)
    if not bare or bare in IMPERSONATION_NAMES:
        return None
    for family, names in FAMILY_NAMES:
        if bare in names:
            return family
    return None
