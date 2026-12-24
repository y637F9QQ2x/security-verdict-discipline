# Security Verdict Discipline

Security Verdict Discipline checks, for each security-predicate call in a Windows service or
driver handler, whether the predicate's return value gates the operation it protects. It
reads the handler's High Level IL and reports a per-handler verdict that marks each result
that is discarded, each result that is stored but never tested by a branch, and each guarded
sink that still runs on the deny path.

Each finding has one of three categories:

- `return-discarded`: the predicate result has no use at all, so execution continues as if
  the check had passed (CWE-252 Unchecked Return Value).
- `return-stored-but-never-branched`: the result is bound to a variable or passed on, but no
  branch tests it (CWE-253 Incorrect Check of Return Value).
- `sink-reached-on-deny-path`: the predicate dominates a sink (so it is the guard for that
  sink), and the sink is still reachable on the edge where the predicate reported denial or
  failure.

The built-in catalog has six predicate families: access checks (SeAccessCheck,
AuthzAccessCheck, AccessCheckByType), privilege checks (SePrivilegeCheck), signature and hash
verification (WinVerifyTrust, BCryptVerifySignature), SID and token comparison (EqualSid,
CheckTokenMembership), token-information queries (GetTokenInformation) and security-status
queries (NtQuerySecurityObject). The impersonation and revert APIs (RpcImpersonateClient,
CoImpersonateClient, RpcRevertToSelf and the rest) are deliberately excluded:
[Impersonation Discipline Verdict](https://github.com/y637F9QQ2x/impersonation-discipline)
covers their return discipline, and the carve-out keeps the two plugins from reporting the
same site.

The core is pure Python and works on facts the caller gathers from Binary Ninja: predicate
and sink sites, each predicate's return SSA facts, a dominance relation and the deny-path
reachable set of each predicate. It never reads bytes, so it runs inside Binary Ninja and
under [bn-orchestrator-mcp](https://github.com/y637F9QQ2x/bn-orchestrator-mcp), which supplies
the same facts.

## Installation

Install via the Extension Manager (`Plugins > Manage Extensions`), or clone this repository
into your user plugins folder (`Plugins > Open Plugin Folder...`).

## Usage

In any view of a function, run `Plugins > Security Verdict Discipline > Audit Security Verdict Discipline`.
The command gathers the function's security-predicate facts from its High Level IL and shows
the verdict as a Markdown report grouped by category, with the predicate and sink addresses
each finding joins. When no UI is available (for example headless), the report is written to
the log instead.

A call counts as a sink when its callee is one of these 33 functions:

| Operation | Functions |
| --- | --- |
| File create, open, write, copy, move and delete | NtCreateFile, NtOpenFile, CreateFileW, CreateFileA, NtWriteFile, WriteFile, CopyFileW, MoveFileExW, DeleteFileW |
| Registry key create and open, value set | NtCreateKey, NtOpenKey, RegCreateKeyExW, RegCreateKeyExA, RegOpenKeyExW, RegOpenKeyExA, NtSetValueKey, RegSetValueExW |
| Device I/O control | NtDeviceIoControlFile, DeviceIoControl |
| Process creation | CreateProcessW, CreateProcessA, CreateProcessAsUserW, ShellExecuteW, NtCreateProcess, NtCreateProcessEx |
| Security-descriptor writes | NtSetSecurityObject, SetNamedSecurityInfoW, SetKernelObjectSecurity, SetFileSecurityW |
| Section and file mapping | NtMapViewOfSection, MapViewOfFile |
| Handle duplication | DuplicateHandle, NtDuplicateObject |

A report is clean only when it has no rows and no truncation note. Per function, each High
Level IL walk of the adapter visits at most 262,144 nodes and descends at most 512 levels of
nesting, and the adapter emits at most 1,048,576 dominance edges. The core reads at most 65,536
sites, 65,536 deny-path facts and 65,536 addresses per fact (1,048,576 across all facts), keeps
at most 65,536 rows (the most severe ones) and stops after a work budget of 2,097,152 units.
Each cap that is hit adds a note to the report (an input, walk or row cap gives the count as
`at least N`; the work budget says the verdict is a lower bound), and a report with such a
note is never clean.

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
- Call sites are matched by callee name against the built-in predicate catalog and sink set,
  resolved from the symbol at a direct call's target. Indirect calls and calls to functions
  outside the sets are not classified. Impersonation and revert APIs are never classified as
  predicates.
- The return-use and deny-path facts the bundled adapter derives are conservative heuristics
  over the High Level IL, not a full dataflow proof: a predicate counts as weakly gated for
  the deny-path verdict only when its gating branch cannot be shown to stop the failure case
  (neither arm returns). When a caller such as bn-orchestrator-mcp supplies the facts
  directly, the core uses them as given.

## Prior art

Several tools flag discarded or mis-checked return values, and several model the Windows
security surface. This plugin reports a handler-level security-predicate return-discipline
verdict over a binary's High Level IL, with an explicit impersonation carve-out. No code from
these projects is used; the implementation follows the public Microsoft Learn API
documentation (SeAccessCheck, AuthzAccessCheck, SePrivilegeCheck, GetTokenInformation) and the
public CWE definitions.

- [CWE-252](https://cwe.mitre.org/data/definitions/252.html) (Unchecked Return Value) and
  [CWE-253](https://cwe.mitre.org/data/definitions/253.html) (Incorrect Check of Return Value),
  MITRE, public domain: the weakness classes this verdict reports.
- [CodeQL](https://codeql.github.com/codeql-query-help/cpp/) (GitHub; MIT query packs) and
  [clang-tidy bugprone-unused-return-value](https://clang.llvm.org/extra/clang-tidy/checks/bugprone/unused-return-value.html)
  (LLVM project; Apache-2.0 with LLVM exception) flag discarded or mis-checked return values in
  C and C++ source.
- [Finding unhandled errors using CodeQL](https://blog.trailofbits.com/2022/01/11/finding-unhandled-errors-using-codeql/)
  (Trail of Bits) treats a return as handled only when it flows into an `if`, `while` or
  `switch` in source code; `return-stored-but-never-branched` applies the same idea to security
  predicates in a binary.
- [VulnFanatic](https://github.com/Martyx00/VulnFanatic) (Martyx00; MIT) is a Binary Ninja
  scanner for memory-corruption patterns.
- [Tanto](https://github.com/Vector35/tanto) (Vector 35; MIT) provides function slicing and
  dominance slices in Binary Ninja.
- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  (James Forshaw, Google Project Zero; Apache-2.0) enumerates RPC servers and models
  registration-time access checks.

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

The repository bundles two pieces of third-party material, each with its notice:

- `.github/workflows/release.yml` is Vector 35's sample plugin release workflow
  ([Vector35/sample_plugin](https://github.com/Vector35/sample_plugin)), copied unmodified;
  see [`.github/PROVENANCE.md`](.github/PROVENANCE.md).
- `tests/fake_binaryninja/` is a hand-written stand-in for the Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api)), used only by the
  tests; see [`tests/fake_binaryninja/PROVENANCE.md`](tests/fake_binaryninja/PROVENANCE.md).

MIT, see [LICENSE](LICENSE).
