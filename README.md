# Security Verdict Discipline

A Binary Ninja helper that audits how a Windows service or driver handler consumes the
return value of each security predicate it calls, and reports a per-handler verdict. It
answers one question a generic slicer does not: over a whole handler, does a security check
actually gate the operation it is meant to protect, or is its verdict discarded, kept but
never acted on, or overrun on the deny path?

The verdict is drawn from a fixed three-category taxonomy:

- `return-discarded`: the predicate result has no use at all. The call decides nothing, so
  execution continues as if the check had passed (CWE-252 Unchecked Return Value).
- `return-stored-but-never-branched`: the result is bound to a variable or passed on, but no
  branch ever tests it, so the verdict changes no control flow (CWE-253 Incorrect Check of
  Return Value).
- `sink-reached-on-deny-path`: the predicate dominates a sensitive sink (so it is the guard
  for that sink), yet the sink is still reachable on the edge where the predicate reported
  denial or failure. The guarded operation runs although the check failed.

The curated predicate family covers access checks (SeAccessCheck, AuthzAccessCheck,
AccessCheckByType), privilege checks (SePrivilegeCheck), signature and hash verification
(WinVerifyTrust, BCryptVerifySignature), SID and token comparison (EqualSid,
CheckTokenMembership), token-information queries (GetTokenInformation) and security-status
queries (NtQuerySecurityObject). The impersonation and revert APIs (RpcImpersonateClient,
CoImpersonateClient, RpcRevertToSelf and the rest) are deliberately excluded: their return
discipline is covered by a separate impersonation-discipline analysis, and this plugin carves
them out so the two never report the same site.

The analysis core is pure Python. It consumes facts the caller gathers from Binary Ninja
(predicate and sink sites, each predicate's return SSA facts, a dominance relation and the
deny-path reachable set of each predicate) and produces the verdict. The core never reads
bytes, so it runs both inside Binary Ninja and through an analysis orchestrator that supplies
the same facts.

## Installation

Install via the Extension Manager (`Plugins > Manage Extensions`), or clone this repository
into your user plugins folder (`Plugins > Open Plugin Folder...`).

## Usage

In any view of a function, run `Plugins > Security Verdict Discipline > Audit Security Verdict Discipline`.
The command gathers the function's security-predicate facts from its High Level IL and shows
the verdict as a Markdown report grouped by category, with the predicate and sink addresses
each finding joins. The report is also written to the log.

A clean handler reports no findings. When the input is larger than the analysis caps, the
report notes `at least N` rather than dropping data silently.

## Settings

Settings live in the `Security Verdict Discipline` group.

| Key | Title | Meaning |
| --- | --- | --- |
| `security_verdict_discipline.showReport` | Show Report | Show a Markdown report after an audit; with it off, the verdict only goes to the log. |

## Limitations

- Dominance is read from the structured High Level IL: a statement dominates the statements
  that follow it in its block and everything beneath them, and a branch or loop body does not
  dominate code outside it. This is sound for structured handlers; it does not model
  irreducible control flow or dominance established only through computed jumps.
- Call sites are matched by callee name against the built-in predicate family and sink set,
  resolved from the symbol at a direct call's target. Indirect calls and calls to functions
  outside the sets are not classified. Impersonation and revert APIs are never classified as
  predicates.
- The return-use and deny-path facts the bundled adapter derives are conservative heuristics
  over the High Level IL, not a full dataflow proof: a predicate counts as weakly gated for
  the deny-path verdict only when its gating branch cannot be shown to stop the failure case
  (neither arm returns). When an orchestrator supplies the facts directly (for example from
  the research project's dataflow verbs), those facts are used as given.

## Prior art

Several tools flag discarded or mis-checked return values, and several model the Windows
security surface; this plugin adds a handler-level security-predicate return-discipline
verdict, with an explicit impersonation carve-out, that they do not produce. No code from
these projects is used; the implementation follows the public Microsoft Learn API
documentation (SeAccessCheck, AuthzAccessCheck, SePrivilegeCheck, GetTokenInformation) and the
public CWE definitions.

- [CWE-252](https://cwe.mitre.org/data/definitions/252.html) (Unchecked Return Value) and
  [CWE-253](https://cwe.mitre.org/data/definitions/253.html) (Incorrect Check of Return Value),
  MITRE, public domain: the weakness classes this verdict reports, not a Windows-security
  predicate verdict over a binary.
- [CodeQL](https://codeql.github.com/codeql-query-help/cpp/) (GitHub; MIT query packs) and
  [clang-tidy bugprone-unused-return-value](https://clang.llvm.org/extra/clang-tidy/checks/bugprone/unused-return-value.html)
  (LLVM project; Apache-2.0 with LLVM exception) flag discarded or mis-checked return values in
  C and C++ source. They are generic, source-level, and not specific to a security-predicate
  family or a deny-path reachability test.
- [Finding unhandled errors using CodeQL](https://blog.trailofbits.com/2022/01/11/finding-unhandled-errors-using-codeql/)
  (Trail of Bits) treats a return as handled only when it flows into an `if`, `while` or
  `switch`; close in spirit to `return-stored-but-never-branched`, but source-level and not
  security-predicate-specific.
- [VulnFanatic](https://github.com/Martyx00/VulnFanatic) (Martyx00; MIT) is a Binary Ninja
  scanner for memory-corruption patterns; it does not model return-value discipline of a
  security decision.
- [Tanto](https://github.com/Vector35/tanto) (Vector 35; MIT) is a generic function-slicing and
  dominance-slice primitive, not a security-predicate verdict.
- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  (James Forshaw, Google Project Zero; Apache-2.0) enumerates RPC servers and models
  registration-time access checks; it does not walk a handler body for predicate return
  discipline.

This project is not affiliated with or endorsed by any of these projects or their authors.

## Development

Run the tests the way CI does, under each of Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core has line and branch coverage of at least 90 percent (enforced by `fail_under`).

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | Points `tests/test_api_conformance.py` at a Binary Ninja installation; the test is skipped when none is found. |
| `SECURITY_VERDICT_DISCIPLINE_PERF` | Enables the opt-in wall-clock checks; they never run in the default suite, where the bounds are asserted functionally. |

## License

This plugin is under the MIT License (see [LICENSE](LICENSE)). It bundles two pieces of
third-party material, each with its notice:

- `.github/workflows/release.yml` is Vector 35's sample plugin release workflow
  ([Vector35/sample_plugin](https://github.com/Vector35/sample_plugin)), copied unmodified;
  see [`.github/PROVENANCE.md`](.github/PROVENANCE.md).
- `tests/fake_binaryninja/` is a hand-written stand-in for the Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api)), used only by the
  tests; see [`tests/fake_binaryninja/PROVENANCE.md`](tests/fake_binaryninja/PROVENANCE.md).

MIT, see [LICENSE](LICENSE).
