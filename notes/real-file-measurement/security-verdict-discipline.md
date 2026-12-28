<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# security-verdict-discipline - released 1.0.1 on set A

Date: 2026-12-29. Routes: A (our byte collector -> released core), B (factsA BN HLIL -> our collector -> released core).

## Released copy and version
- Source: `bn-measure/_released/security-verdict-discipline`, exported with `git archive 1.0.1`. plugin.json version 1.0.1, `security_verdict_discipline.__version__` 1.0.1.
- Orchestrator status with `--plugins-root bn-measure/_released` (`runs/factsA/_tools/orch_status.py`, orchestrator venv python): row `security-verdict-discipline` version 1.0.1, location `bn-measure/_released/security-verdict-discipline`, released_copy true, fallback {}, binaryninja_imported false. Saved: `runs/setA/security-verdict-discipline/_orch_status.json`.
- Every route-A row file records `core_file` = `bn-measure/_released/security-verdict-discipline/security_verdict_discipline/core/failpath.py`. Only `core.*` was imported. The released `bn_adapter.build_handler` was NOT run: it needs a live bv, and no Python-exec verb exists on the silent instance (recon blocker). Both routes therefore run the released core over a collector we wrote.

## Files used (set A selection, all x64 with PDB)
| file | sha256 | route B facts |
|---|---|---|
| kernelbase.dll 10.0.26100.10248 | fdc5194a65b53456e86d50a1d287f2f3687ba3ccda787bd6d4344cf5c479a1e5 | not run (no facts) |
| UpdateAgent.dll 10.0.26100.10248 | 275024776b192328e172f57c9b34c8967909f85260cd94974c63be16ae60d480 | not run (no facts) |
| comsvcs.dll 2001.12.10941.16384 | 4d6dea23a6b1eb00362e6ab9f17038bcf6857538fdfcd71cb54988ba9c4dd96a | factsA/comsvcs.dll__4d6dea23.json |
| shell32.dll 10.0.26100.7840 | 09496951ae429ea0c5d38f4dba7e109a4f6292d9fb783a0e3ec78a1141abcfe6 | not run (no facts) |
| appinfo.dll 10.0.26100.10248 | 0a2256ce353e737f12fb6fa256dc929e97df011b246429363c7b075f67d958c5 | factsA/appinfo.dll__0a2256ce.json |
| msi.dll 5.0.26100.10248 | 2c0326e14438158ce46f0e72fbd93a668e1eeba71b3a287f22cceb92916ab7bf | not run (no facts) |
| combase.dll 10.0.26100.10248 | 760ac8db83a3c80bdb488068a9fe487b1446018748c5f1f8f740b4486e22bb2c | not run (no facts) |
| win32kfull.sys 10.0.14393.726 | 72fe96be235be4d1aad9e6a3bba60605fc381f42effa5967aeb39920eb323d81 | not run (no facts) |
| sdengin2.dll 10.0.19041.746 | 4ff38493930a578e3df991e508b08c8ed8db351e70db128b3283670047e21999 | not run (factsA sdengin2 is build 19041.2486, another file, and was not collected for this plugin) |
| InstallService.dll 10.0.26100.10248 | 8a4cf1710065af7af9448d442e2b34e7e3b4852894e856a02cd0545760678377 | not run (no facts) |
| BootCriticalUpdatePlugin.dll 1.0.0.1 | 93727e6ac44a4e9503b8045c0579484437b7c05c593ad6b5ec5415c61fc99bab | not run (no facts) |
| localspl.dll 10.0.18362.693 | 7a3fd7887f77030168644a740f9377f00d51e790f4c5536789673653acb1a1b8 | factsA/localspl.dll__7a3fd788.json |

For the three files with facts, the sha256 in the facts equals the file sha256. The facts subjects are capped at 60 functions per file (appinfo 88 of 95, comsvcs 60 of 257, localspl 60 of 276), so route B sees 36/35, 17/17 and 24/30 of the byte-level predicate functions.

## Method
- Route A (`runs/setA/security-verdict-discipline/_tools/route_a.py`): oracle `pebytes` (.pdata + capstone + IAT) lists predicate and sink sites per function. Our walker follows the fate of RAX through register and stack copies, both arms of every jcc, and calls. Its result is one of discarded, tail, returned, passed, stored, branched or unknown, mapped to the adapter's flags: statement or tail means not used; branched means branched; return, argument or stored means used but not branched; unknown means return_known false. No dominance or deny facts come from bytes, so sink-reached-on-deny-path is not exercised in route A. Answer key (`answers/security-verdict-discipline/A/`, written now; there was no existing key): `oracle.judge_call` over the same byte facts. Out-parameter APIs with a discarded return, and unknown fates, are left undetermined.
- Route B (`_tools/route_b.py`): each subject's HLIL text from the facts (BN read verbs), plus byte-decoded catalog sites in the subject's pdata range, because the facts `sites` list held only the facts run's own relevant imports and missed NtQuerySecurityObject, NtSetSecurityObject, GetSecurityInfo and CreateFileW. Sites are matched to HLIL occurrences, and slot, variable and if-tests are read from the text. Dominance and weak-gating deny reach come from HLIL nesting. Key: `oracle.py <pe> <oracle_facts>` run now, written to `answers/security-verdict-discipline/B/`.
- Route B fidelity check (capstone): 142/142 facts calls whose site bytes decode have the same callee, and the HLIL slot agrees with the byte RAX fate on all 142. The 2 calls not seen in bytes are BN thunk functions (appinfo 0x18001b2c5, 0x18001b435). AipAddTokenUserInTokenSD (appinfo 0x180019324) was read by hand: NtSetSecurityObject at 0x180019546 sits in the success arm of every predicate, so no deny-path row is expected. The plugin is silent there.
- Undetermined key entries were resolved by hand from capstone disassembly (`_tools/dis.py`, `_tools/probe_check.py`).

## Before-numbers (runs)
Route A (core wall time is under 5 ms per file; file wall time includes PE parsing and decoding):
| file | funcs (detect) | pred sites (detect) | rows | discarded | stored | key rows | key undetermined | wall s |
|---|---|---|---|---|---|---|---|---|
| kernelbase | 78 (78) | 124 (124) | 9 | 4 | 5 | 1 | 7 | 0.66 |
| UpdateAgent | 12 (12) | 31 (31) | 14 | 13 | 1 | 0 | 6 | 0.46 |
| comsvcs | 17 (17) | 35 (35) | 4 | 4 | 0 | 4 | 0 | 0.23 |
| shell32 | 30 (30) | 45 (45) | 3 | 2 | 1 | 2 | 1 | 0.88 |
| appinfo | 35 (35) | 70 (70) | 2 | 2 | 0 | 1 | 1 | 0.16 |
| msi | 19 (19) | 22 (22) | 1 | 1 | 0 | 1 | 0 | 0.41 |
| combase | 37 (37) | 68 (68) | 2 | 2 | 0 | 2 | 0 | 0.81 |
| win32kfull | 20 (20) | 26 (26) | 3 | 2 | 1 | 2 | 0 | 0.93 |
| sdengin2 | 11 (11) | 16 (16) | 1 | 1 | 0 | 1 | 1 | 0.17 |
| InstallService | 16 (16) | 22 (22) | 4 | 3 | 1 | 1 | 2 | 0.42 |
| BootCriticalUpdatePlugin | 1 (1) | 6 (6) | 3 | 3 | 0 | 0 | 0 | 0.06 |
| localspl | 30 (30) | 45 (45) | 1 | 1 | 0 | 0 | 1 | 0.22 |
| total | 306 | 510 | 47 | 38 high | 9 medium | 15 | 19 entries (15 on plugin rows) | |
Byte fates of the 510 sites: branched 459, discarded 38, returned 7, unknown 4, passed 1, stored 1. sink-reached-on-deny-path: 0 rows (not exercised). truncated: none.

Route B: appinfo 36 functions, 70 sites, 4 rows (3 discarded, 1 stored); comsvcs 17 functions, 35 sites, 4 rows (4 discarded); localspl 24 functions, 39 sites, 0 rows. Deny reach 0, truncation 0, wall time 0.13 to 0.32 s.
No crash, hang, empty output, silent cut or wrong count: the function and predicate counts match detect.py on all 12 files.

## Judgement (M5)
Answer key after manual resolution (all 15 undetermined plugin rows were resolved as no row; the oracle's "right" on shell32 0x1802c596e was reversed: EqualSid -> ebx -> `mov eax, ebx` -> ret, so the verdict goes to the caller, which our walker lost across the security-cookie call):
- Route A right rows: 14/47 (29.8%). By kind: return-discarded (high) 14/38 (36.8%); return-stored-but-never-branched (medium) 0/9 (0%). Highest severity (high): 14/38.
- Route B right rows: 5/8 (62.5%). return-discarded 5/7, stored 0/1.
- Required places (key rows the plugin must emit): route A 14/14, route B 5/5 (100%). The plugin missed no key row.
- Documented cases: 0/0. The README names no real-file result, and the design-note sites (setupapi 0x2b41a, appidsvc 0xaae7) are not in set A. Not measurable.
- Undecided share: the plugin has none (the adapter always sets return_known; route A gave 4 unknown sites, which stay silent). The key started with 15/47 plugin rows (31.9%) undetermined, 0 after manual resolution.
- Blind judgement from bytes and facts: all 50 distinct plugin rows (47 route A plus 3 route-B-only), fixed order file then address, with the strict rule "the ignored or unbranched value is the verdict-bearing output". Result: 4/50 right (msi 0x1800d3be3, combase 0x18013d0cd, sdengin2 0x180076c87, InstallService 0x180023fbb: real buffer queries whose return is ignored). By kind: discarded 4/40 (38 route A plus the 2 route-B thunk rows; appinfo 0x18001a021 appears in both routes and is counted once); stored 0/10 (9 plus appinfo 0x18002a535). The other 10 key-right rows are GetTokenInformation or ZwQueryInformationToken size probes (r8 = 0, r9 = 0, the code then tests GetLastError or the length). These are: kernelbase 0x180176978; comsvcs 0x1800d28b4, 0x1800d29c8, 0x1800de2b3, 0x1800e89d1; shell32 0x1804f0d77; appinfo 0x18001a021; combase 0x1801dda57; win32kfull 0x1c00c63c6, 0x1c011c13e. The return of a size probe is always FALSE by design, so "continues as if the check had passed" is false for them. The oracle counts them right; the claims file calls them debatable.
- Auditor read of the top 20 rows (severity order): 1/20 worth following up (combase 0x18013d0cd: GetTokenInformation(TokenIntegrityLevel) return ignored, then the buffer pointer at [rsp+0x90] goes to RtlSidDominates; it is not initialized before the call in the decoded window). msi, sdengin2 and InstallService pre-zero the buffer (fail-safe). The other top rows are WinVerifyTrust CLOSE calls and size probes. An xref list of the catalog imports, read at the next instruction, shows the same sites as fast. The plugin shows nothing that plain views do not.

## Pass/fail per criterion
| criterion | result |
|---|---|
| >=95% right among highest-severity rows | FAIL: 14/38 (36.8%) by the key; 4/38 blind |
| >=85% right among all rows | FAIL: 14/47 (29.8%) route A, 5/8 route B; 4/50 blind |
| >=85% required places found | PASS: 14/14 route A, 5/5 route B |
| >=80% documented cases found | N/A: 0/0 |
| no crash/hang/silent-cut/wrong-count | PASS |
| >=5 of top-20 worth following up and shows more than plain views | FAIL: 1/20 |
| README/plugin.json true on real files | FAIL (see readme_untrue) |

Overall: FAIL.

## Defects (file + row)
1. Known weak point A, confirmed: WinVerifyTrust with dwStateAction = 2 (WTD_STATEACTION_CLOSE) reported as high return-discarded. There are 20 such rows, and all WinVerifyTrust discarded rows on set A are CLOSE calls. UpdateAgent.dll (13): 0x1800bb252, 0x1800bb75b, 0x1801aabba, 0x1801aad0c, 0x1801aaeb2, 0x1801aaf60, 0x1801aaf8e (immediate 2); 0x1801aa4e7, 0x1801aa62d, 0x1801aa77f, 0x1801aa8c9, 0x1801aaa10 (`mov [rbp], esi` with esi = r13+2 and r13 = 0); 0x1801ab161 (ebx = 2). BootCriticalUpdatePlugin.dll 0x180045f78, 0x180045fd1, 0x1800460ce (immediate 2). kernelbase.dll 0x180156f49 (`mov dword [rcx+0x30], 2`). InstallService.dll 0x1802175ff, 0x180217727 (r14d = rsi+2, with rsi = 0). localspl.dll 0x18006fb52 ([rbp-0x80] = [rsp+0x80] = 2).
2. `return Pred(...)` wrappers reported as medium stored-never-branched although the verdict goes to the caller. kernelbase 0x18009d4d4 RtlEqualSid, 0x1800fb984 RtlAreAllAccessesGranted, 0x180106304 RtlEqualPrefixSid, 0x1801817d4 RtlAreAnyAccessesGranted; win32kfull 0x1c027d138 RtlEqualSid; UpdateAgent 0x1801a6dec and InstallService 0x180214a1b (CLOSE wrappers); shell32 0x1802c596e; appinfo 0x18002a535 (route B HLIL `return EqualSid(...) != 0`).
3. A tail call is reported as high return-discarded. Route B, from BN HLIL `return X(...) __tailcall` in thunk functions: appinfo 0x18001b2c5 GetTokenInformation, 0x18001b435 CheckTokenMembership. Every import thunk BN lists as a function gives one false high row.
4. Out-parameter verdict APIs are judged only by their return: kernelbase 0x1801a049a and 0x1801a0517 RtlCheckTokenMembershipEx (the out byte [rsp+0x30] is tested or stored); shell32 0x18054147a and appinfo 0x180054822 CheckTokenMembership (IsMember is returned).
5. A verdict derived through a conversion call counts as never branched: kernelbase 0x180140e2e NtQuerySecurityObject -> RtlNtStatusToDosErrorNoTeb -> `test ebx, ebx; js`.
6. Size probes count as discarded verdicts (10 rows, listed above). They match the claim's literal definition but give no audit value.

## Gaps and caveats
- The released adapter's HLIL walker was not run (blocker: no exec verb). Route A replaces it with a byte collector. Known deviation: our walker counts setcc and cmov as a branch, while the adapter does not; that could hide plugin false positives (for example appinfo 0x18002a535 is silent in route A but reported in route B). Route B uses BN HLIL text with a text parser. Neither route verifies the adapter's own while/switch or copy handling.
- sink-reached-on-deny-path: 0 rows in both routes. Its correctness is not verified on set A and needs set B (windows.storage, AppXDeploymentServer, wersvc) with live facts.
- 9 of 12 files have no route B facts. Weak point A rests on route A (byte-level CLOSE proven; plugin behaviour inferred from the adapter's statement-slot rule, which the claims file confirms from the source).

Weak point status: confirmed (UpdateAgent.dll 0x1801aa4e7 and the 19 more CLOSE rows above). Tail-call and out-parameter defects are also confirmed on set A.

## Set B decision
Date: 2026-12-29. Independent deciding judge (no part in the oracle or the fix). Work dir: `bn-measure/_decideB/security-verdict-discipline/`.

### Versions
- RELEASED: `git archive 1.0.1` exported to `_decideB/security-verdict-discipline/released` (plugin.json 1.0.1).
- FIXED: workspace checkout `suite/security-verdict-discipline` HEAD 5075506 ("Stop reporting state calls, out-parameter verdicts and returned results as unchecked"; plugin.json still says 1.0.1).
- Only `core.*` and `security_verdict_discipline/__init__.py` were imported (no `import binaryninja` in either; grep checked; the scripts assert `binaryninja` is not in `sys.modules`). The `bn_adapter` was not run in either version (no exec verb in silent BN). So both routes run the real core over a collector we wrote. For FIXED, the collector also fills in the new optional site facts. `return_to_caller` and `passed_to_callee` come from the byte RAX fate (route A) or the HLIL text (route B). `out_param_verdict` and `takes_state_action` come from the core helpers. `state_action` is set only when pebytes proves an immediate stored to `[WINTRUST_DATA+0x30]` on the stack. That stands in for the fixed adapter's BN dataflow query (`get_parameter_at` StackFrameOffset + `get_stack_contents_at`) and is weaker than it.
- Tools: `_tools/route_a_rel.py`, `route_a_fix.py`, `route_b_rel.py` and `route_b_fix.py` are copies of the set A tools with the paths changed. Also `compare.py`, `regdefs.py` and `rowctx.py`. Answer key: frozen `oracle.judge_call` (route A, same byte facts), and frozen `oracle.py <pe> <oracle_facts>` (route B). The route B oracle facts are byte-identical for both versions.

### Files used (set B selection + set B negatives)
| file | sha256 | route A | route B facts |
|---|---|---|---|
| windows.storage.dll 10.0.26100.10248 | 548ea605a0321f4500e1266eced4b9de115f475b14449530f967e7aea640f3d4 | run | not run (no facts) |
| ntoskrnl.exe 10.0.22621.608 | 87b093efcd5052320585b0f42c755ae9ccf7674b03494adcebb98bff110d9601 | run | not run (no facts) |
| AppXDeploymentServer.dll 10.0.26100.10248 (no PDB) | 91748a71fbec53f17e16402326085d9a4fcd250eafdf29a2184ccfdbd73c4e2d | run | factsB/AppXDeploymentServer.dll__91748a71.json |
| win32kbase.sys 10.0.15063.0 | 641b6b2ca42a7cd40d0fcb370029d1fa06f48307ad1ea37954659d8fd1dae247 | run | not run (no facts) |
| MoUsoCoreWorker.exe 1512.2611.3032.0 | ff018baf1f367bd79ba26545f075e93da43091249fa531f1c8f0cf6b1a2b20cb | run | not run (factsB usocoreworker.exe__9573f51b is another file) |
| schedsvc.dll 10.0.26100.9974 | 8854c53d903aef6f3ff705156a44bf59dd4c6edc37a553ab0907e5a2033e35a4 | run | factsB/schedsvc.dll__8854c53d.json |
| usosvc.dll 10.0.18362.53 | 35fcf37639de5630be5f33be160156deaa627ccfb77114088584a69fb5b5cd6e | run | factsB/usosvc.dll__35fcf376.json |
| usosvcimpl.dll 1512.2611.3032.0 | a90b65adaa4f68927caa1e7e8fa0f18d53aa9295a7f5a89d94671b55e911a8d4 | run | factsB/usosvcimpl.dll__a90b65ad.json |
| wersvc.dll 10.0.26100.7309 | 2a4730306506d8247136f8862745eaa16b71336300bc624bcf2bf9610a933eb0 | run | factsB/wersvc.dll__2a473030.json |
| setupapi.dll 10.0.26100.10068 | 3e6c25f5816099e77e0d739b0b433279d19e0bb5c507fe2a6102920dce71b597 | run | factsB/setupapi.dll__3e6c25f5.json (the weak-point function 0x18002b2b4 is not a facts subject: 60 of 170 subjects, cap) |
| spoolsv.exe 10.0.19041.1052 | 9173a9237b82b7a2bf80d7d70ff65f09a89097cb32f04725b861d8faf6515f9a | run | factsB/spoolsv.exe__9173a923.json |
| dxgkrnl.sys 10.0.26100.10248 | f452160592c5423304fd6b991ea3913d08771e044e9c34fd6a63eb9ce5c02c3a | run | not run (no facts) |
| bthserv.dll (negative) | fb54b90661225d5c811ac9e600eef066a524bac4a3405e06a9fddd7d01eea52a | run | not run |
| bcmfn2.sys (negative) | 9ad12e18a042c5b8efb19297bc2e7bd1fef75a138fefb64c6bf0261fd3e53ab1 | run | not run |
| RTCore64.sys (negative) | 01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd | run | not run |
| WinRing0x64.sys (negative) | 11bd2c9f9e2397c9a16e0990e4ed2cf0679498fe0fd418a3dfdac60b5c160ee5 | run | not run |

### Raw runs
Route A, rows per file, released / fixed: windows.storage 9/4, ntoskrnl 45/29, AppXDeploymentServer 3/2, win32kbase 6/5, MoUsoCoreWorker 6/6, schedsvc 1/0, usosvc 4/3, usosvcimpl 4/4, wersvc 0/0, setupapi 3/0, spoolsv 2/2, dxgkrnl 2/2, negatives 0/0. Total 85 / 57. The fixed version printed undecided lines: windows.storage 3, ntoskrnl 2, AppX 1, schedsvc 1. For every one of the 12 files, the function and predicate-site counts equal detect.py (564 functions and 844 predicate sites in total). The 4 negatives have 0 sites, so they are vacuously clean. No crash, hang, empty output or truncation. The wall time is at most 6.6 s per file (ntoskrnl), through heavy.py.
Route B (7 files with facts), rows released / fixed: AppX 1/1, schedsvc 3/0, usosvc 3/3, usosvcimpl 2/2, wersvc 17/16, setupapi 0/0, spoolsv 0/0. Total 26 / 22. Fixed undecided lines: schedsvc 1, wersvc 1. The first `sink-reached-on-deny-path` rows of the measurement are the 16 on wersvc (both versions). These rows rest on the HLIL-nesting emulation described under Method; the adapter itself did not run.

### Key resolution by hand (capstone; listed so it can be re-checked)
- 13 WinVerifyTrust sites, all WTD_STATEACTION_CLOSE (2). The key had them as undetermined (dwStateAction not an immediate). Verdict: no row.
  - MoUsoCoreWorker 0x14007f1f1 and 0x14007f26d: [rbp-0x70] = r13d = r15+3, with r15 = -1. rbp = rsp+0x100, and WINTRUST_DATA is at rsp+0x60.
  - MoUsoCoreWorker 0x14007f5cf: [rbp-0x49] = r14d = rsi+2, with rsi = 0.
  - MoUsoCoreWorker 0x1400805a2 and 0x1400805b5: [rbp-0x70] = esi = rdi-0x56, with edi = 0x58.
  - MoUsoCoreWorker 0x140080811, AppX 0x1803b54c6 and usosvcimpl 0x180078359: `mov dword [rcx+0x30], 2`, where the structure is a parameter.
  - usosvc 0x180051543 and 0x1800515cb: `mov dword [rbp-0x70], 2`, with rbp = rsp+0x100.
  - usosvcimpl 0x1800773d9, 0x180077455 and 0x1800777b7: the same patterns as MoUsoCoreWorker.
- No row, because the result goes to a conversion call and then `test eax; js`: windows.storage 0x18017d20b, 0x18017d35a and 0x1801e90ca (GetTokenInformation).
- No row, because IsMember is returned to the caller (`mov ebx,[rsp+0x30]` ... `mov eax,ebx; ret`): schedsvc 0x1800025b5 CheckTokenMembership. The route B oracle key said return-discarded here, and that is reversed.
- No row, because the result is returned: ntoskrnl 0x1406864db (`mov al,dil; ret`) and 0x1406e7c71 (`movzx eax,bl; ret`), both SePrivilegeCheck.
- The key said right, and this is reversed to no row, because the byte collector got the fate wrong:
  - ntoskrnl 0x1403218fd SeAccessCheckFromStateEx is returned across the cookie check (rax is kept).
  - spoolsv 0x14001028f and 0x1400102b2 EqualSid: `test eax; cmovne esi` ... `test esi; je`, so the result is branched.
  - Both versions report these 3 rows, because our collector feeds both. The real fixed adapter on HLIL would probably be silent here (not verified).
- No row for the 16 wersvc deny-path rows. All 4 predicates are size probes with a null buffer and length 0. In 0x18001ce9e GetKernelObjectSecurity and 0x18001d254, 0x180024ee1 and 0x18002ab88 GetTokenInformation, the "failure" is the expected path to the real query. So the sink does not run "although the check reported denial".
- Left undetermined (counted as not right): AppX 0x1801b004a RtlEqualSid (the derived value goes to RtlCreateAndSetSD as data) and wersvc 0x180034527 CheckTokenMembership (route B, passed on).

### Released vs fixed on set B (numerator/denominator)
| measure | RELEASED 1.0.1 | FIXED 5075506 |
|---|---|---|
| right rows, all, route A | 41/85 (48.2%) | 41/57 (71.9%) |
| right rows, high, route A | 31/50 (62.0%) | 31/45 (68.9%) |
| right rows, all, route B | 2/26 (7.7%) | 2/22 (9.1%) |
| right rows, high, route B | 1/22 (4.5%) | 1/21 (4.8%) |
| right rows, all, A+B | 43/111 (38.7%) | 43/79 (54.4%) |
| right rows, high, A+B | 32/72 (44.4%) | 32/66 (48.5%) |
| required places (key rows emitted) | A 41/41, B 2/2 | A 41/41, B 2/2 |
| documented cases | 0/0 (README names no real-file result) | 0/0 |
| crash/hang/silent-cut/wrong-count | none (16/16 files, counts = detect) | none |
| top 20 worth following up | 3/20 | 3/20 |
| README/plugin.json true on set B | no | no (see below) |

The fixed rows that are still wrong:
- 13 WinVerifyTrust CLOSE calls whose dwStateAction our stand-in did not prove. The real BN dataflow would probably prove 10 of them, all except the 3 with a caller-built structure: AppX 0x1803b54c6, MoUso 0x140080811 and usosvcimpl 0x180078359 (not verified).
- 3 collector-fate artifacts.
- 16 deny-path rows on size probes (route B).
- 2 route B WinVerifyTrust CLOSE calls (usosvc 0x180051543, 0x1800515cb), which our stand-in also missed (immediate value through rbp).

If the 10 stack-structure CLOSE rows and the 3 artifacts are taken away in the fixed version's favour, route A would be 41/44 (93.2%) all and 31/34 (91.2%) high. That still misses >=95% high. This best case is computed by hand from the counts above. Most of the remaining "right" high rows are also size probes, or SeAccessCheck calls whose AccessStatus or GrantedAccess out-parameter is read next, and the frozen oracle counts them right.

Top 20 (severity order, files alphabetical): AppX 1 and MoUso 6 (all CLOSE), dxgkrnl 2 (size probes), then the first 11 high ntoskrnl rows. Worth a follow-up: ntoskrnl 0x140382702 (ZwQueryInformationToken result ignored, then the buffer is used for RtlCreateSecurityDescriptor), 0x1403828f2 (SeQueryInformationToken TokenUser pointer dereferenced without a check) and 0x14049c4eb (out value compared, no pre-init in the window). That is 3/20, from an auditor read of capstone windows only. The same top 20 holds for both versions. Each of the 3 sites is one catalog-import xref away in a plain view.

README (FIXED) on set B:
- The statement that `sink-reached-on-deny-path` means the guarded sink runs although the predicate reported denial is false on all 16 wersvc rows (size probes), under our emulation of the adapter's deny facts.
- The new limitation text is honest about size probes (return-discarded), about an unproven dwStateAction, and about heap or caller-built structures. 3 such CLOSE rows remain as high rows, with the undecided note in the message.
- RELEASED also fails, because it has no state-call carve-out (setupapi, MoUso, usosvc and others).

### Weak point: setupapi.dll 10.0.26100.10068, WinVerifyTrust at 0x18002b41a (RVA 0x2b41a)
- Bytes (capstone): `lea r8,[rbp-0x19]` (WINTRUST_DATA), `mov dword [rbp+0x17],4` (= +0x30 dwStateAction = WTD_STATEACTION_AUTO_CACHE_FLUSH), `call WinVerifyTrust`, then `add rsp; pop; ret`, so RAX is returned.
- RELEASED shows the defect. Row in function 0x18002b2b4: `return-stored-but-never-branched` (medium), predicate 0x18002b41a, "the result of WinVerifyTrust at 0x18002b41a (signature-verify predicate) is stored but never tested by a branch". That is a verdict row on a state call that has no verdict. Our collector sees the returned fate, so it is a medium row; if BN's HLIL makes the call a statement, the real adapter would give a high return-discarded row instead. The released version has 2 more such rows in the same file: 0x18000bcaa (high return-discarded, dwStateAction 4) and 0x1800e6ed7 (medium, dwStateAction 2, returned).
- FIXED no longer shows it. Function 0x18002b2b4 gives rows [], no undecided line, clean true. Both state_action = 4 (verdictless) and return_to_caller = true suppress it. The other 2 setupapi rows are gone as well (setupapi 3 -> 0).
- Caveat: this rests on route A and our immediate-store stand-in for the fixed adapter's BN dataflow. That function is not a route B facts subject, and the real adapter was not run.

### Pass line, FIXED on set B
- >=95% right among high rows: FAIL. Route A 31/45, route B 1/21.
- >=85% right among all rows: FAIL. Route A 41/57, route B 2/22.
- >=85% required places found: PASS. 41/41 and 2/2.
- >=80% documented cases: N/A, 0/0.
- Robustness on all 16 files: PASS.
- >=5 of the top 20 worth following up, showing more than plain views: FAIL, 3/20.
- README and plugin.json true: FAIL (deny-path sentence on wersvc).

Overall: FAIL. The fix removes the weak point (setupapi 3 -> 0; ntoskrnl returned wrappers 16 -> 0; out-parameter and passed-on rows become undecided lines). It raises route A precision from 48.2% to 71.9% and loses no required row. Decision: reduced.

## Final record summary (2026-12-29)

Finalized from this record and the run, fix and decide outputs on disk. No new measurement was run for this summary; anything not on disk is marked not measured.

### Before numbers (set A, released version)
- In the sections above: "Before-numbers (runs)"; "Judgement (M5)".

### After numbers, set A (fixed version)
- Not measured: no after-fix run on set A is on disk. Only the released version was measured on set A.

### After numbers, set B (released and fixed versions)
- In "Set B decision" above, subsections: "Versions"; "Files used (set B selection + set B negatives)"; "Raw runs"; "Key resolution by hand (capstone; listed so it can be re-checked)"; "Released vs fixed on set B (numerator/denominator)"; "Weak point: setupapi.dll 10.0.26100.10068, WinVerifyTrust at 0x18002b41a (RVA 0x2b41a)"; "Pass line, FIXED on set B".
- The final verdict is the last paragraph of "Pass line, FIXED on set B".

### Files used, with sha256
- The two "Files used" tables above hold 12 (set A) and 16 (set B) distinct sha256 values.

### Fixes applied
- Commit 5075506 (2026-12-29) "Stop reporting state calls, out-parameter verdicts and returned results as unchecked": 11 files changed, 660 insertions(+), 37 deletions(-). Files: README.md, plugin.json, security_verdict_discipline/bn_adapter.py, security_verdict_discipline/core/failpath.py, security_verdict_discipline/core/model.py, security_verdict_discipline/core/predicates.py, security_verdict_discipline/core/report.py, security_verdict_discipline/core/retflow.py, tests/fake_binaryninja/binaryninja/__init__.py, tests/test_api_conformance.py, tests/test_verdict_channels.py. Named in the set B section as FIXED. Before the push, that local commit was folded into one commit together with this record and the README changes; the code is the same.

### Not verified
- After-fix numbers on set A: not measured.
- The released and fixed `bn_adapter` were never run on a live view; "Released copy and version" and "Versions" give the reason.
- The byte collector and its deviations from the adapter are described in "Method" and "Gaps and caveats".
- `sink-reached-on-deny-path` has no set A evidence; see "Gaps and caveats".
- The 3 collector-fate rows, the 16 wersvc deny-path rows and the 13 unproven CLOSE rows are open; see "Key resolution by hand" and "Released vs fixed on set B".
- The setupapi weak-point result rests on route A only; see its caveat.
- 19 file-table rows above are marked not run (no facts for that file).
