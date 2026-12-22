"""Seeded fuzzing of the core.

Each test runs at least 2000 iterations from a fixed seed, so failures are reproducible.
Malformed input may only raise the core's own :class:`ParseError`; a valid handler always
analyzes, and every verdict row satisfies the stated invariants.
"""

from __future__ import annotations

import random

from security_verdict_discipline.core import model
from security_verdict_discipline.core.dominance import dominance_reach, dominates
from security_verdict_discipline.core.errors import ParseError
from security_verdict_discipline.core.failpath import analyze, evaluate
from security_verdict_discipline.core.model import parse_handler
from security_verdict_discipline.core.report import markdown_report, text_report, to_summary

ITERATIONS = 2000
SEED = 20261221
_ADDRS = (0, 1, 7, 0x1000, 0x1100, 0x1200, 0x1300, (1 << 64) - 1)
_JUNK = (None, 0, 1, -1, True, "x", 2.5, [], {}, (1 << 64), "predicate", [1, 2], {"kind": "sink"})
_FAMILIES = model.FAMILIES


def _random_site(r: random.Random) -> dict:
    site = {"kind": r.choice(model.SITE_KINDS), "addr": r.choice(_ADDRS)}
    if r.random() < 0.8:
        site["family"] = r.choice(_FAMILIES)
    if r.random() < 0.7:
        site["return_used"] = r.choice((True, False))
    if r.random() < 0.7:
        site["return_branched"] = r.choice((True, False))
    if r.random() < 0.3:
        site["return_known"] = r.choice((True, False))
    if r.random() < 0.3:
        site["label"] = r.choice(("SeAccessCheck", "NtCreateFile", "", "x" * 10))
    return site


def _random_handler(r: random.Random) -> dict:
    addrs = [r.choice(_ADDRS) for _ in range(r.randrange(1, 6))]
    return {
        "sites": [_random_site(r) for _ in range(r.randrange(0, 8))],
        "dominance": [[r.choice(addrs), r.choice(addrs)] for _ in range(r.randrange(0, 10))],
        "deny_reach": [
            {"predicate": r.choice(addrs), "reaches": [r.choice(addrs) for _ in range(r.randrange(0, 4))]}
            for _ in range(r.randrange(0, 4))
        ],
    }


def _mutate(r: random.Random, handler: dict) -> object:
    choice = r.randrange(6)
    if choice == 0:
        return r.choice(_JUNK)
    mutated = dict(handler)
    if choice == 1 and mutated["sites"]:
        site = dict(r.choice(mutated["sites"]))
        site[r.choice(("kind", "addr", "family", "return_used", "label", "bogus"))] = r.choice(_JUNK)
        mutated["sites"] = [site]
    elif choice == 2:
        mutated["sites"] = r.choice(_JUNK)
    elif choice == 3:
        mutated["dominance"] = r.choice((_JUNK, [[r.choice(_JUNK)]], [[1, 2, 3]], [r.choice(_JUNK)]))
    elif choice == 4:
        mutated["deny_reach"] = r.choice(
            (_JUNK, [{"predicate": r.choice(_JUNK)}], [{"reaches": [1]}], [{"predicate": 1, "reaches": r.choice(_JUNK)}])
        )
    else:
        mutated[r.choice(("extra", "sites", "dominance"))] = r.choice(_JUNK)
    return mutated


def test_fuzz_valid_handlers_always_analyze():
    r = random.Random(SEED)
    known_addr_seen = False
    saw_rows = False
    for _ in range(ITERATIONS):
        raw = _random_handler(r)
        report = analyze(raw)
        site_addrs = {site["addr"] for site in raw["sites"]}
        assert report.clean == (len(report.rows) == 0 and not report.truncated)
        for row in report.rows:
            saw_rows = True
            assert row.category in model.VERDICTS
            assert row.severity == model.SEVERITY_BY_VERDICT[row.category]
            assert row.message and "\n" not in row.message and "\r" not in row.message
            assert row.family == "" or row.family in model.FAMILIES
            for addr in (row.predicate, row.sink):
                assert addr is None or addr in site_addrs
                known_addr_seen = known_addr_seen or addr is not None
        assert markdown_report(report).endswith("\n")
        assert text_report(report).endswith("\n")
        summary = to_summary(report)
        assert sum(summary["by_category"].values()) == len(report.rows)
    assert saw_rows and known_addr_seen


def test_fuzz_malformed_input_raises_only_parse_error():
    r = random.Random(SEED + 1)
    accepted = 0
    rejected = 0
    base = _random_handler(r)
    for _ in range(ITERATIONS):
        raw = _mutate(r, base)
        try:
            parse_handler(raw)
        except ParseError:
            rejected += 1
            continue
        accepted += 1
    assert rejected > 100 and accepted > 50


def test_fuzz_dominance_reach_is_consistent():
    r = random.Random(SEED + 2)
    for _ in range(ITERATIONS):
        handler = parse_handler(_random_handler(r))
        sources = frozenset(site.addr for site in handler.sites)
        reach = dominance_reach(handler, sources)
        for source in sources:
            assert source in reach[source]  # reflexive
            for target in reach[source]:
                assert dominates(reach, source, target)
        for source in sources:
            for middle in reach[source]:
                if middle in sources:
                    assert reach[middle] <= reach[source]


def test_fuzz_evaluate_matches_analyze_rows():
    r = random.Random(SEED + 3)
    for _ in range(ITERATIONS):
        raw = _random_handler(r)
        handler = parse_handler(raw)
        assert list(analyze(raw).rows) == evaluate(handler)


_ODD_KEYS = (0, 1, -1, None, (1, 2), (), 2.5, True, frozenset({1}))


def test_fuzz_non_str_keys_raise_only_parse_error():
    # Insert int/None/tuple (and other hashable non-str) keys at each mapping level: the
    # handler, a site and a deny-path fact.  Only ParseError may escape, never TypeError.
    r = random.Random(SEED + 4)
    rejected = 0
    for _ in range(ITERATIONS):
        handler = _random_handler(r)
        level = r.randrange(3)
        key = r.choice(_ODD_KEYS)
        if level == 0 or (level == 1 and not handler["sites"]) or (level == 2 and not handler["deny_reach"]):
            handler[key] = r.choice(_JUNK)
            if r.random() < 0.5:
                handler["extra"] = 1  # mix str and non-str unknown keys
        elif level == 1:
            site = dict(handler["sites"][0])
            site[key] = r.choice(_JUNK)
            if r.random() < 0.5:
                site["bogus"] = 1
            handler["sites"] = [site] + handler["sites"][1:]
        else:
            fact = dict(handler["deny_reach"][0])
            fact[key] = r.choice(_JUNK)
            handler["deny_reach"] = [fact] + handler["deny_reach"][1:]
        try:
            parse_handler(handler)
        except ParseError:
            rejected += 1
    assert rejected == ITERATIONS  # every odd key is an unknown field
