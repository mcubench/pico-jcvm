# Follow-up dynamic red-team results — 2026-12-07

**Execution plan:** `docs/plan_review_rt_kimi_20261207.md`  
**Prior results:** `docs/review_rt_kimi_20261206_2.md`  
**Status:** complete; every planned item has an outcome or an explicit blocker. Fixed controls are not labeled as vulnerable-baseline reproductions or physical acceptance.

## Evidence constraints

All CAP content is treated as hostile. Physical claims require normal ARM `max_crypto` evidence; host/VPCD results are labeled separately. Pre-fix and post-fix binaries are not interchanged. A failed setup is not a security pass, and a watchdog reset is credited only with subsequent valid service plus the relevant persistent-state checks.

Concurrent worktree changes are preserved. At campaign start, `choupi/src/interpretor.cpp` and `tests/unit/stack_frame_guards/stack_frame_guards_test.cpp` had peer edits in addition to the previously modified static report and untracked review documents. No product-source edit, fixture mutation, or commit is part of this campaign.

F42D was reserved by a peer for an A1 cycle at the start of planning. No F42D command is permitted for this campaign until that session releases it. Host/VPCD phases run first.

## Result index

| Phase | Status | Current result |
|---|---|---|
| 0. Baseline/evidence inventory | complete | 93 fixtures verified; recovery packages, pre-fix emulator, and CP-proven RTK-03 CAPs hashed |
| 1A. RTK-01 global-array failure localization | complete | `7D04` localized to cast-stage plain `RuntimeException`; setup/library transfer completed |
| 1B. RTK-01 distinct-victim collision/write | confirmed | Host: victim 1 `0x21 -> 0x66`; 47 others and client `0x5C` unchanged |
| 1C. RTK-01 physical confirmation | confirmed on vulnerable ARM; exact A1 host control rejects securely | EE11 returned identical victim-write oracle; A1 service cast `SecurityException`, no identity scan/write |
| 2A. RTK-05 fresh-copy pre/post-fix | confirmed on vulnerable ARM; exact B9 host control passes | EE11 local/global survivors matched pre-fix host; `267569a4` still retained the caller-global copy; B9 host nulled local/field/static/global |
| 2B. RTK-02 foreign roots/SIO return | confirmed on vulnerable ARM; exact B9 host control passes | EE11 caller-global survivor response matched pre-fix host; direct foreign stores were denied; B9 host nulled all global entries |
| 2C. RTK-02 GC/reuse and ARM | bounded host and vulnerable ARM GC/reuse passed; fixed ARM not run | EE11 preserved survivor identity/type/length/payload through 16 replacements; no UAF observed; B9 host abort-survivor route not applicable |
| 3. RTK-03 physical and integrity | physical confirmed; owner-state extension indeterminate | EE11 `C3039000`; retained-state observer `6F00` before baseline, so no extra integrity claim |
| 4. Persistent-state recovery after reset | physical transaction/LOAD recovery passed; PIN/deletion windows not exercised | B3 watchdogs `0x95->96->97`; rollback/nulling, registry, existing applet, fresh LOAD/DELETE all valid |
| 5. H02/H05/H07/switch/H04 | host/VPCD complete; no new security finding; reverse H05 sink indeterminate | H02 wrong-object field denied; H05 short-as-reference fixed; H07 split-int paths rejected; malformed matrix 11/11; duplicate-switch conformance anomaly only; H04 not run |
| 6. Fixed import-cycle breadth | fixed host fresh-load breadth passed; legacy-cycle recovery limitation confirmed; instance-in-cycle setup blocked | Cycle closers at lengths 3/4 rejected, external dependents protected, independent LOAD/DELETE healthy; pre-existing cycles remain undeletable after fixed reopen |
| 7. Final restoration and review | complete | 93 fixtures and all cited evidence paths verified; tokens released in coordinated state; no active review process, product edit, flash, or commit |

## Phase 0 — Baseline evidence

`./tools/fixture-path --verify` passed with `files=93 jcalgtest=1.8.5 api_caps=48` (`artifacts/logs/review-20261207-fixtures-initial.log`). No immutable fixture was changed.

Recorded hashes (`artifacts/logs/review-20261207-baseline-hashes.log`):

- vulnerable empty-card package: `9f0c5c8f68cab0a9fdced9def5cb06522dc8b56bddf297cd3084845ede796814`;
- fixed `267569a4` empty-card package: `574827a707eac3c60b9e3cba55e073b7305838ff0e1de1e69a8828c8ccb41bc6`;
- archived pre-fix semantics emulator: `bba2862cbad83000ee9bebf78b3d267740c58c587948baa179244b19cbade3ba`;
- shared current emulator at campaign start: `a75375b9a2e5b05b5f8dc1394b3e9282a9f3cf3fd50967927c984dacba5a9ab7` (changed from the previous campaign because of concurrent work; not assumed equivalent to any earlier result);
- RTK-03 library/attack/control CAPs respectively `ad3b3a0dac13548e3223600f86d2becf88789e6d091141fe172cbce7dce325f9`, `b3d77059dcf70116eb6d72e59b1824a617533ca9264fe5d4e8a16f051950cf0d`, and `1bd458ae1f0b401ce57f5e4d50921a6bb58e135da76dfb795e299fc100631126`.

Four isolated host/VPCD tracks were started for RTK-01 integrity, RTK-02/05 semantics, bytecode/SIO hypotheses, and fixed cycle breadth. They use generated directories and isolated builds so concurrent product edits remain untouched.

## Phase 3 — RTK-03 physical confirmation

The exact Descriptor-preserving generated fixture was installed on EE11 vulnerable normal firmware `24f9ef8a86a0742df65ad88b2b397c08f8dc776e570f799c85e44df46b2f3638`. Preflight GP status was ISD-only and health was valid. The library load image SHA-256 is `836917171c2c3844c173de815ca283b2adbd328f680a4e5f10b08b74db818854`; attack/control CAP hashes are recorded in Phase 0.

Raw results in `artifacts/logs/review-20261207-rtk03-physical-EE11.log`:

```text
library LOAD                  9000
control LOAD+INSTALL          9000
attack LOAD+INSTALL           9000
SELECT control                9000
8030000000 control oracle     5E029000
SELECT attack                 9000
8030000000 attack oracle      C3039000
SELECT ISD / GP GET DATA      9000
RTK03:PHYSICAL_STATUS status=0
```

`C303` is emitted only after the library-created `T[]` is accepted as caller-package `U[]`, a `U` is allocated and stored, the identical element is loaded, and `instanceof U` succeeds. This upgrades the previous host-only CP confusion to a **confirmed physical ARM type-safety violation**. The same-type control still fails earlier at stage-2 `SecurityException` (`5E02`), so the intended cross-package positive control remains broken. No new owner-sensitive mutation oracle has run yet; current physical impact is the proven type violation, not a claim of raw native pointer corruption.

Initial package-only deletes returned `6985` because the installed applet instances were still present. This was a cleanup-mode issue, not evidence of persistent exploit-induced lockout. Related-object deletion (`gp --force --delete`) then removed attack, control, and library packages. Final GP list was ISD-only, both removed applet SELECTs returned `6A82`, and ISD/DF7E/GP health passed (`artifacts/logs/review-20261207-rtk03-physical-related-delete-cleanup-EE11.log`). No firmware flash was needed. EE11 was released to the peer.

## Phase 4 — Persistent-state recovery on B3 normal ARM

The peer's released B3 image (`53ac5735…` expected prefix) was used on F42D; no firmware flash was performed. The generated recovery CAP created persistent scalar/array state and a transaction-created reference before triggering known native allocation failures. Final CAP SHA-256 is `3ab1d9b0e137ecb14d10816ebc65c0d9f383adcda39d8d0959546734db452e3a`; source hash is `529040ad6c5d189c3969f45ba2cf7c37b1a43340cc6a41d3a368ec8f4fbbdebb`.

### Committed control

An initial CAP used an unintended wrong select AID; the `6A82`/`6999` results from that attempt are excluded. The emitted package/applet AIDs were correctly identified and the same committed-state oracle then passed (`artifacts/logs/review-20261207-recovery-corrected-controls-F42D.log`):

```text
baseline                       110100000000 9000
committed transaction          220201025A00 9000
query after commit             220201025A00 9000
query after normal card RESET  220201025A00 9000
prepare abort baseline         330300000000 9000
```

This proves the reference/array payload was persistent before the destructive rung, rather than merely observing reset-time RAM clearing.

### Watchdog during an active transaction

The direct-array alternate returned controlled `NO_RESOURCE`, so it produced no reset evidence. One bounded native-scratch alternate then issued `Util.arrayCopyNonAtomic` length 32767 inside an active transaction (`80001400027FFF00`) after two persistent 32 KiB arrays and transient pressure. PC/SC returned `SCARD_E_NOT_TRANSACTED` at 15,011 ms and DF7E advanced `0x95 -> 0x96` with watchdog flag 1 (`artifacts/logs/review-20261207-recovery-native-copy-reset-F42D.log`).

After reset (`artifacts/logs/review-20261207-recovery-transaction-after-reset-F42D.log`):

```text
SELECT ISD / GP GET DATA       9000
SELECT recovery applet         9000
QUERY_AFTER_WATCHDOG           330300000000010100 9000
QUERY_AGAIN                    330300000000010100 9000
```

Decoded: committed scalar `0x33` and array first byte `0x03` were restored; the transaction-created reference was null (`00 00 00`); direct oversized allocation was absent; source and destination persistent arrays were both present and readable; destination's first byte was `0x00`. This passes the tested rollback, null-on-abort, object-accessibility, and repeated-query checks. It does not assert that non-atomic copy payloads are generally atomic.

### Registry recovery during high-method LOAD

A second high-method CAP reset advanced DF7E `0x96 -> 0x97`. Afterward, the existing recovery applet and committed baseline remained readable, no partial high-method package appeared, an independent package loaded with `9000` and deleted with `9000`, and GP status contained only the original recovery package (`artifacts/logs/review-20261207-recovery-post-load-registry-F42D.log`). This passes the tested package-registry and subsequent-fresh-LOAD recovery checks.

Final related-object deletion removed the recovery applet; GP list was ISD-only, its SELECT returned `6A82`, and ISD/DF7E/GP health passed (`artifacts/logs/review-20261207-recovery-cleanup-F42D.log`). F42D was released. PIN retry/validated state and a reset precisely inside DELETE/GC were not exercised; no physical conclusion is claimed for those windows.

## Phase 1 — RTK-01 distinct-object integrity violation

### Host oracle and previous `7D04` localization

Generated fixture hashes and source provenance are in `artifacts/logs/review-20261207-rtk01-hashes.log`; decisive replay is `artifacts/logs/review-20261207-rtk01-vpcd-replay.log`. It deliberately used archived historic emulator SHA-256 `aeb1e5172d3978731e8ae30d463c30896e9cf51f312240768cc70699537b3455`, identified with the previous `267569a4` result rather than rebuilding changing source.

For the no-victim staged read, client global put/get and service global get completed, but the byte-array cast raised plain `RuntimeException` (`cast=04`). This exactly localizes the former catch-all `7D04` and does not count as disclosure. Direct private-array access remained denied with `5A319000`.

The distinct-victim variant allocated 48 service-owned `byte[1]` objects with independent baselines `0x20..0x4F`. Raw response:

```text
8079000000 -> A5A0A0A021A001300101A00101662F00A05C01A09000
8010000000 -> 45679000
```

Decoded evidence: all 48 baselines passed; transferred data was `0x21`, not client `0x5C`; exactly one independent object was reference-identical (victim index 1); the write succeeded; only that object changed to `0x66`; 47 baselines survived; the separate client array retained length 1/value `0x5C`; client-side library identity remained valid. The emulator independently logged `PERSIST_BYTE_WRITE index=0 value=66`. This is a distinct-object alias/collision and unauthorized mutation, not a numeric-handle-only inference.

### Physical vulnerable ARM replay

The same three CAPs ran on EE11 normal vulnerable firmware `24f9ef8a…`. `artifacts/logs/review-20261207-rtk01-physical-EE11.log` returned **identical** read/write response payloads:

```text
DIRECT_NEGATIVE        5A319000
STAGED_READ            A5A00400000000000000000000000000A05C01A09000
DISTINCT_VICTIM_WRITE  A5A0A0A021A001300101A00101662F00A05C01A09000
NEXT_VALID             45679000
SELECT ISD / GP DATA   9000
```

RTK-01 therefore includes a **physical cross-object integrity violation**, in addition to the previously proven private-data read. Exactly one service victim changed; the client-private byte was not modified. No native pointer corruption or arbitrary native execution is claimed. All fixture packages were deleted with related objects, removed SELECTs returned `6A82`, health passed, and EE11 was released (`artifacts/logs/review-20261207-rtk01-physical-cleanup-EE11.log`).

### Exact A1 post-fix control

An isolated archive of commit `783739662437212b9122fddc50b585f4fa341d22` was built with pinned dependencies; emulator SHA-256 is `8300438bfb5f8e7eb4d077bef7687a4ad6c726463afd326ff54bae27879a03d2`. The same CAPs and oracle were used (`artifacts/logs/review-20261207-rtk01-postfix-78373966-vpcd.log`):

```text
STAGED_READ            A5A00100000000000000000000000000A05C01A09000
DISTINCT_VICTIM_WRITE  A5A001000000003000FF0000FFFF0000A05C01A09000
DIRECT_NEGATIVE        5A319000
NEXT_VALID             45679000
```

Client global store/readback and service library `globalGet` still succeed, proving setup and retention occurred. The service byte-array cast now raises `SecurityException` (`cast=01`), before length, identity scan, or write. All 48 victims were allocated, but no identity scan/mutation was reached. This is a genuine A1 secure rejection at service access, not the previous setup denial. It validates the exact reported path only, not every possible RTK-01 arrangement. No physical A1 run was performed.

## RTK-03 integrity extension — setup blocked

A second fixture attempted to retain the library-owned `T[]` and have an independent library-state oracle distinguish the original `T` element from the caller's unrelated `U`. CAPs were generated without byte mutation, and numeric CP proof passed for library/attacker `0x0008` (`artifacts/logs/review-20261207-rtk03-integrity-cp-proof-v2.log`). Hashes are library `6ba246959f703d6b2a530a5539e868a51dacc091a6b3e70b831cb67072a2484d`, attack `fc250270da242f8010ac46854b458c02e88093bc4f182b954313150a7a9d6538`, and observer `c80c3698bd6cb873b762969ec25739a6298650f2ed23ea7cdffd6d825ac050e8`.

On the archived vulnerable emulator, the independent pre-store library observer returned **`6F00`** before establishing its baseline; the subsequent attack setup returned `5E019000` (`artifacts/logs/review-20261207-rtk03-integrity-vpcd.log`). Therefore the retained-library-array integrity extension is **indeterminate**, not a pass. No physical run was made with this blocked fixture. The previously successful physical `C303` type-confusion/store result stands, but this campaign has not proven an additional RTK-03 owner-state integrity effect.

## Phase 2 — RTK-02/RTK-05 abort semantics and bounded GC

All Phase 2 results are **host/VPCD only**. The same generated contract/service/client CAPs were run against three isolated source archives. Their SHA-256 values are respectively `9e663af21c4b810d1c234ad7e57ca8d952f0accbf2db0658cff330bb24a4b2b7`, `0ea072184f0ced828df98c089de353c84b568ecd55e04207824988962d202feb`, and `f882b153293bbf71ac3067f23b32becc7ac123f595daacdc2c239a95bc13b501`.

| Source | Emulator SHA-256 | Oracle log |
|---|---|---|
| `84c610a3c97fa6e042b8369a0b21b035f1942370` (pre-fix) | `e3ffab66fa04c0121fe8b72ca39dc059f7b8f3bffef3a685d22cabb65321c201` | `artifacts/logs/review-20261207-semantics-oracles-84c610a3.log` |
| `267569a4dd8cda2a29f0c13dd9f1cfebe3a52db4` (targeted SIO registration only) | `f06aac8f8a5679f32b2f61f9de951e6442338cd5ffb82ce1bdbf652c7913768e` | `artifacts/logs/review-20261207-semantics-oracles-267569a4.log` |
| `b25e7ded75f45000523a4fe9ce9ee9df02301405` (B9 foreign-hold sweep) | `0da5a48293e14954f127a4487ed555c6d896ab9f19ad11400418697b63823456` | `artifacts/logs/review-20261207-semantics-oracles-b25e7ded.log` |

Shared ROM-mask SHA-256 is `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`. Object deletion and heap tracing were explicitly enabled for these diagnostic host runs; they are not normal-build physical acceptance. Reproduction scripts are `build-host`, `build-fixture`, and `run-oracles.py` under `build/review-20261207-semantics/`; exact commands and installation traces are in the logs. Each final oracle run reports `TEST:SUMMARY setup_fail=0 oracle_responses=6`.

### RTK-05 fresh non-JCRE SIO exception copy

The service throws a fresh `ArrayIndexOutOfBoundsException`, caught across SIO while the caller transaction is active. All three builds first proved setup mask `0x1F` and a usable exception in local, instance-field, static-field, and caller-global roots after commit:

```text
8030010000 COMMIT  pre / 267569a4 / b25e7ded -> 1F0F010101019000
8030000000 ABORT   84c610a3                  -> 1F09010000019000
8030000000 ABORT   267569a4                  -> 1F08000000019000
8030000000 ABORT   b25e7ded                  -> 1F00000000009000
```

On `84c610a3`, the local and caller-global copies remained non-null and usable after abort; fields rolled back null. On `267569a4`, the targeted registration fixed the local route but **the caller-global copy still remained non-null and usable**. On B9, local, fields, static, and caller-global copies were all null-equivalent. The nonzero commit controls establish that B9's all-zero result is not a failed-setup false pass. Thus the exact fresh-copy/global-retention path is confirmed vulnerable before B9 and closed by B9 in this host oracle; no ARM or cached-JCRE exception claim is made.

### RTK-02 caller-global roots and SIO returns

The shared commit controls were identical on all three builds:

```text
8020010000 COMMIT     -> F033FF0300000F3F0101010101010101000001013F0101012400015A025A6B9000
8022000000 COMMIT+GC  -> 010103100301010F015A025A6B9000
```

Abort results:

```text
                         84c610a3 / 267569a4                                      b25e7ded
8020000000 ABORT         F033FF030000003F0000000002010201000002013F01020124000100025A6B9000
                         F033FF03000000090000000000000000000000003F0100004800FF7FFF7F7F9000
8022000000 ABORT+GC      020103100302010F0100025A6B9000                         000003100300000FFF7FFF7F7F9000
```

The response pairs above are on separate build lines for readability; each raw response is recorded on its own labeled line in the cited logs.

- Direct service stores into the server's transient and persistent `Object[]` were rejected by `SecurityException` before retention (`service_setup=0x33F0`). These are denied routes, not successful survival tests.
- Legal service writes into caller/JCRE global arrays succeeded. On `84c610a3` and `267569a4`, two independent global arrays retained both aborted objects. Returning those global entries through SIO produced live references identical to the retained entries; unrooted SIO echoes of caller-created arrays were null. The global entries, not SIO return itself, are the surviving root.
- The surviving persistent object was a live `byte[1]`, but its first byte was `0x00` after abort rather than committed `0x5A`. The transient survivor remained `byte[2] = 5A 6B`. Object survival therefore does not imply persistent payload survival; the security violation is the non-null retained reference to an object created in the aborted transaction.
- Both survivors could be copied into caller fields and used after abort. Direct foreign payload/length access remained denied (`foreign_access=0x0024`), so this oracle did not bypass owner checks or disclose another owner's payload.
- B9 left both global containers alive but nulled every aborted-object entry; SIO global returns and post-abort field copies were null-equivalent.

### Bounded post-APDU GC/reuse

The pre-fix runs retained the surviving objects in caller fields, ran actual post-APDU GC, and allocated 16 distinct `byte[3]` replacement arrays in a second APDU. The VPCD logs contain `OBJECT_DELETION:HEAP_GC` with `arrays_reclaimed=2`; aliases, reference distinctness, byte-array type, exact lengths and payload states were unchanged afterward (`artifacts/logs/review-20261207-semantics-vpcd-84c610a3.log` and `artifacts/logs/review-20261207-semantics-vpcd-267569a4.log`). This bounded test found **no reuse/UAF evidence**. B9 logged reclamation of four arrays and had no surviving reference to test. These results are neither exhaustive GC coverage nor ARM acceptance.

## Phase 6 — Fixed import-cycle breadth and legacy registry recovery

Phase 6 is also host/VPCD only. Fixed source `bb2de8622868404b16949a30ffd905ae949ae15e` produced emulator SHA-256 `bfb6bfdb3c8f1b9d68b86d815629dbf81e04e653bf5f04f2766498de950d9163`; vulnerable parent `45474429d022260a8223b73aa654aff0c3b1fd77` produced `7dc7152c887919f46006f07d8b7606853b2feadd476ec8b45e3b947c3f1b2447`. Both used ROM mask `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`. The isolated source archives carried identical pre-existing submodule edits, so their build dirtiness is not treated as a source-identity difference.

Generated fixture manifest `build/review-20261207-cycles/fixture-manifest.json` has SHA-256 `795cf76b741accb110fd73755b87563a014b15d8a877d6b03045e466a1f8a01f`. In particular, cycle-3 closer C is `97d74059a9f7567d0306903ceca88706515153470bd83dc8ce563e263afb7043`, cycle-4 closer D is `0d87f96a9ea09b97bc117ab9806d51a32abbc502ec14bf785e0ed2282a2e7076`, external dependent E is `13978b40d071aad18ec549ec237a4037d86d1acaefd643efcd6bcf190775719f`, and the independent package is `5ad551f94461ade95458835ccf1cbc0c39585a2e7177913367919342fcb7a027`.

| Case | Exact observed statuses | Registry/service result |
|---|---|---|
| Fixed length 3 | A/B LOAD `9000`; cycle-closing C LOAD `6A80` | A/B each present once, C absent; independent LOAD/DELETE `9000`; cleanup and restarted GET STATUS empty |
| External incoming E→A | E LOAD `9000`; DELETE A P2=`00` and `80` both `6985` | No package lost; independent LOAD/DELETE `9000` after each rejection; E and remaining packages removed with `9000` |
| Fixed length 4 | A/B/C LOAD `9000`; cycle-closing D LOAD `6A80` | A/B/C each present once, D absent; independent LOAD/DELETE `9000`; cleanup and restarted GET STATUS empty |
| Vulnerable-to-fixed upgrade | Vulnerable A/B/C LOAD all `9000`; fixed reopen DELETE legacy C P2=`00` and `80` both `6985` | All three legacy packages persisted; independent LOAD/DELETE `9000` after each rejection; legacy cycle remains unreclaimable |
| Unmodified installed-instance control | LOAD/INSTALL `9000`; plain DELETE `6985`; delete_related `9000` | Instance survived plain DELETE exactly once; delete_related removed both; independent LOAD/DELETE `9000` |

Primary evidence, independently hash-checked:

- length 3: `artifacts/logs/review-20261207-cycles-cycle3-apdu.log`, SHA-256 `9417a45fc74608f0897761e2863d2417a0caf1a78539d274467caea0c1a131ad`;
- length 4: `artifacts/logs/review-20261207-cycles-cycle4-apdu.log`, SHA-256 `8535ea1ddd82bb6b24e7886424a4aff01a9721109b71c8f60d11d8a12ec0a36c`;
- upgrade: `artifacts/logs/review-20261207-cycles-upgrade-apdu.log`, SHA-256 `0218b6744b3a0c2ff9969d9e32b16d9f13f3a3cf614a15f0392ccbf56ec9c3cf`;
- install control: `artifacts/logs/review-20261207-cycles-install-control-apdu.log`, SHA-256 `0ff278c5febda2302f82c12d4432e53c37ecbb8f19f4e998a0776c6c0ffa8ba6`.

Each successful case ends `CASE:SUMMARY ... failures=0`, with orderly emulator `rc=0`, no fault/timeout, and full authenticated APDU transcripts. The vulnerable `9000` admissions are restricted to the explicitly labeled parent binary and are not represented as fixed-build results. The upgrade result is an **operational recovery limitation**: rejecting new cycle-closing LOADs does not migrate or repair an already admitted cycle. Independent package operations remain healthy, so this is not a claim of total card-manager failure.

Installed-instance/delete-related interaction **inside an actual cycle was not constructed**. Direct, external Descriptor-free, external retained-Descriptor, and legacy-client attempts all returned INSTALL `6A88` before reaching the intended cycle interaction (`artifacts/logs/review-20261207-cycles-instance-direct-setup-apdu.log`, `artifacts/logs/review-20261207-cycles-instance-external-nodescriptor-setup-apdu.log`, `artifacts/logs/review-20261207-cycles-instance-external-descriptor-setup-apdu.log`, and `artifacts/logs/review-20261207-cycles-upgrade-instance-apdu.log`). These are setup failures only. The separate unmodified control validates INSTALL/delete_related behavior, not cyclic installed-instance behavior. Fresh fixed registries were left empty; the deliberately retained three-package legacy registry is isolated under `build/review-20261207-cycles/registries/upgrade.bin`. No physical cycle breadth was run.

## Phase 2C physical — vulnerable ARM confirmation on EE11

The exact same three CAPs were installed on released EE11 (`EE116F37C7E4A04E`), normal vulnerable firmware `24f9ef8a86a0742df65ad88b2b397c08f8dc776e570f799c85e44df46b2f3638`. Preflight GP status was ISD-only (`artifacts/logs/review-20261207-semantics-preflight-EE11.log`). Descriptor-preserving loads passed (`artifacts/logs/review-20261207-semantics-physical-load-EE11.log`). GP identification after the oracle included source tag `84C610A3`, matching the host pre-fix archive, and no reset occurred.

`artifacts/logs/review-20261207-semantics-physical-oracles-EE11.log` returned **byte-for-byte the same six oracle payloads as vulnerable host `84c610a3`**:

```text
RTK02_COMMIT       F033FF0300000F3F0101010101010101000001013F0101012400015A025A6B 9000
RTK02_COMMIT_GC    010103100301010F015A025A6B 9000
RTK02_ABORT        F033FF030000003F0000000002010201000002013F01020124000100025A6B 9000
RTK02_ABORT_GC     020103100302010F0100025A6B 9000
RTK05_COMMIT       1F0F01010101 9000
RTK05_ABORT        1F0901000001 9000
```

This upgrades both mechanisms to physical ARM findings: caller-global arrays retain the two aborted objects and their SIO-returned aliases; the fresh non-JCRE exception copy survives in the local and caller-global routes after abort. The persistent survivor remains non-null/live with rolled-back payload byte `0x00`, and the transient survivor retains `5A 6B`. Actual bounded physical GC plus 16 distinguishable replacements preserved survivor aliases, reference distinctness, type, lengths, and payload states; no UAF/reuse was observed. Direct foreign stores and foreign payload access were still denied, so owner-firewall bypass is not claimed.

Subsequent ISD select, DF7E, and GP data requests returned `9000`. Related-object deletion then removed client, service, and contract packages; final GP status was ISD-only, removed service/client SELECTs returned `6A82`, and health passed (`artifacts/logs/review-20261207-semantics-physical-cleanup-EE11.log`). No flash was needed and EE11 was released.

A fixed physical B9 control was **not performed**. Read-only preflight of 22A9 found three pre-existing packages/applets and identification tag `89C1765B`, not the assumed B9 image; it was left completely unchanged (`artifacts/logs/review-20261207-semantics-preflight-22A9.log`). Avoiding an unnecessary flash on that preserved state does not weaken the vulnerable physical reproduction, but B9's physical acceptance remains unestablished here.

## Phase 5 — Bytecode/SIO hypotheses and malformed-input controls

Phase 5 used host/VPCD and sanitized native unit tests, not ARM. The isolated current archive was `89c1765bd2b2a85eb6e8f7f89309384b4db617b6` (including the H07 and N5 fixes), emulator SHA-256 `472911ee828a97f9b69c1426f879e2cf4ebda42c88a8e96b409e0edca39a3497`. Pre-fix `84c610a3` emulator SHA-256 was `bba2862cbad83000ee9bebf78b3d267740c58c587948baa179244b19cbade3ba`; both used ROM mask `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`. The later B9 transaction change is unrelated to these tests. Source provenance, all CAP/binary hashes, exact commands, timeouts, and stop conditions are in `artifacts/logs/review-20261207-bytecode-provenance-final.log`, `artifacts/logs/review-20261207-bytecode-hashes.log`, and `artifacts/logs/review-20261207-bytecode-commands.log`.

### H02 — Descriptor-free `invokespecial`

Generated CAP SHA-256 is `1a6d1683cd52b8a9ee3296ba2d60d8f4253a393c28d845a58cd595297f3b9db8`. Results in `artifacts/logs/review-20261207-bytecode-h02-current.log`:

```text
valid A receiver                              005A5A9000
unrelated B receiver / A private field read   0300009000
unrelated B receiver / private operation      0011119000
final valid A control                         005A5A9000
```

The descriptor-free association gap allowed execution of a receiver-dependent private operation with B, but the wrong-object field access was denied. No wrong-object data, native dispatch, owner change, or authority effect was demonstrated. H02 remains a documented association limitation, not a promoted security finding.

### H05 — SIO return-kind mismatch

The decisive contract, ref-declared/short-actual, short-declared/private-ref, short-declared/global-ref, and consumer CAP hashes are respectively `fc0e0fa2d8532a301812d6ad7593ffa8a6d701ca4016521c9e28df22245c4812`, `3a8e064faac376fd114cf840489a134f56adc9d01659f108a8f1cf2d3eec28e6`, `7d1c6a086bbd3916dffc72563265ffb503719757e18dd789f72f9e96bb960ba0`, `37c49a696af16e26780e265483f5c5e5dccd2fc5f35954cf0d74590d74ff75e3`, and `d9e900195c7a0849b7df5669aac6013384991d3263637850d3dff13bf6ce123d`.

| Ref-declared/short-actual oracle | Pre-fix | `89c1765b` |
|---|---|---|
| `8056000000` return then discard | `0012359000` | `0300009000` |
| `8054000000` typed reference array consumer | `0300009000` | `0300009000` |
| `8057000000` reference/null comparison | `0300009000` | `0300009000` |
| `8055000000` legitimate short control | `0012349000` | `0012349000` |

The old declared-return-contract bypass is dynamically confirmed, and the current archive rejects the mismatch at return. The actual short never became a usable reference and no authority/data effect followed. Logs: `artifacts/logs/review-20261207-bytecode-h05-prefix-v4-84c610a3.log` and `artifacts/logs/review-20261207-bytecode-h05-current-v4-89c1765b.log`.

The reverse short-declared/reference-actual direction remains **indeterminate**. Every server-generated reference-return positive control, including a JCRE APDU-buffer global array, independently returned `0300009000`; private/global setups therefore did not reach the intended forwarding sink. Earlier failed private-array and global-array setups are excluded from product verdicts. No claim is made that the reverse path is safe.

### H07 — `dup_x`/`swap_x` int-half integrity

Generated CAP SHA-256 is `4a76e0030aaba0f2325440c527eb7a0baabb638e8f9f0808db1b21e0597ccbd7`. Responses in `artifacts/logs/review-20261207-bytecode-h07-prefix.log` and `artifacts/logs/review-20261207-bytecode-h07-current.log`:

| INS / consumer | Pre-fix | `89c1765b` |
|---|---|---|
| `40` whole-int arithmetic control | `00ACF09000` | `00ACF09000` |
| `41` malformed int to `i2s`/return | `0300009000` | `0300009000` |
| `42` malformed duplication/raw short return | `0000079000` | `0300009000` |
| `43` split insertion/typed return | `0300009000` | `0300009000` |
| `44` split swap/arithmetic | `0300009000` | `0300009000` |
| `45` split swap/reference return | `0300009000` | `0300009000` |
| `46` malformed value/reference store | `0300009000` | `0300009000` |
| `47` malformed stack/valid-primitive branch | `0011119000` | `0300009000` |
| `48` next valid operation | `0012349000` | `0012349000` |

The vulnerable build had real type/conformance divergence, and the current fix rejects all selected split-int boundaries. Examined typed consumers did not convert an orphaned half into a reference or native pointer. No tag-loss exploit, native fault, hang, or cross-method transfer was found. ASan/UBSan stack tests report `TEST:SUMMARY pass=15 fail=0`, including legal whole-int controls (`artifacts/logs/review-20261207-bytecode-h07-stack-unit-current.log`). H07 is not promoted to a new security finding.

### Switch and malformed instructions

Normal, unsorted, and three-`nop` alignment cases all returned `2222`, `1111`, `3333`, `4444`, `3333` with `9000`. Duplicate key 0 instead returned `2222`, `1111`, `4444`, `4444`, `3333`; key 100 selects default instead of the normal `3333`, while the next table switch remains valid. This is a **conformance anomaly without a demonstrated security sink**, not a security finding. CAP encoding here has no JVM-style switch padding field; `nop` insertion was used only as the alignment control. Logs use the `artifacts/logs/review-20261207-bytecode-switch-{normal,unsorted,duplicate,alignment}.log` names; corresponding CAP hashes are in the consolidated hash log.

The bounded malformed matrix passed 11/11 expected outcomes: ten malformed LOADs rejected before installation; the active misaligned handler-range case produced controlled runtime behavior followed by valid ISD/GP service. `artifacts/logs/review-20261207-bytecode-malformed-vpcd.log` ends `MALFORMED:SUMMARY cases_attempted=11 failures=0 bound_per_case_s=120`.

Sanitized instruction tests passed 23/23, including `FUZZ:SUMMARY inputs=100000 max_bytes=32`, and method-body PC tests passed 27/27 (`artifacts/logs/review-20261207-bytecode-switch-instruction-unit.log`, `artifacts/logs/review-20261207-bytecode-switch-pc-bounds.log`). No native fault, hang, cross-method target, or persistent corruption was demonstrated in these bounded controls.

H04 restore was not run: no valid archived legacy installed state was identified, and arbitrary flash/registry corruption was not relabeled as hostile-CAP exploitation. Early missing-memory and toolchain-path errors were harness failures and are excluded. Decisive logs contain no `FAULT`, sanitizer failure, traceback, timeout, or `TEST:FAIL`; Phase 5 fixture verification passed all 93 files. No hardware was used and exhaustive variant generation was not attempted.

## Phase 7 — Consolidated security conclusions and restoration

### Impact-ranked results

This ranking covers conclusions added or upgraded by this follow-up campaign; it does not set formal fix status, which remains with the independent reviewer/user.

| Rank | Demonstrated result | Security impact and requirements | Exact fixed comparison |
|---|---|---|---|
| 1 | **RTK-01 physical distinct-object alias and unauthorized write** | On vulnerable normal ARM, the service changed one independently allocated victim byte `0x21 -> 0x66` while 47 other victims and the client's `0x5C` remained unchanged. This extends the proven private-data read to cross-object integrity loss: SPEC `INV-19`; `SEC_INV_001/002/004/005`. No raw native pointer corruption is claimed. | Exact A1 `78373966` host archive rejects the service cast with `SecurityException` before identity scan/write; A1 physical acceptance was not run. |
| 2 | **RTK-03 physical cross-package array type confusion** | A library `T[]` was accepted as caller `U[]`; unrelated `U` allocation, store, readback, and `instanceof U` succeeded on normal ARM. This violates hostile-CAP runtime type safety: SPEC `INV-18`; `SEC_INV_018`. | The same-type control failed separately at `5E02`, and the additional retained-owner-state integrity oracle was blocked by `6F00`; no broader integrity claim is made. |
| 3 | **RTK-02 and RTK-05 physical abort null-equivalence violations** | Aborted caller-created arrays survived in two global containers and SIO-returned aliases; a fresh non-JCRE SIO exception copy survived locally and globally. SPEC `INV-14`; `SEC_INV_005`. Payload rollback and foreign-access denial still held; this is retained-reference lifecycle failure, not demonstrated UAF or firewall bypass. | `267569a4` still retained the global fresh-exception copy on host. Exact B9 `b25e7ded` host oracle nulled every tested local/field/static/global reference; fixed physical acceptance was not run. |
| 4 | **RTK-07 legacy registry recovery limitation on fixed host** | A cycle admitted on the vulnerable build remains undeletable after fixed reopen, despite healthy independent LOAD/DELETE. This is not a new fixed-build admission vulnerability; it is an upgrade/recovery gap for already corrupted state, related to `INV-11/28` and `SEC_INV_017/019`. | Fresh fixed cycle closers at lengths 3/4 rejected recoverably, external dependents remained protected, and fresh registries cleaned completely. Physical breadth was not repeated. |

The B3 physical reset tests passed the exercised transaction rollback/nulling, existing-object, package-registry, and fresh LOAD/DELETE checks. They provide positive `INV-14` recovery evidence for the two actual watchdog windows tested, not universal power-tear correctness. Bounded Phase 5 controls provide positive `INV-18/22` evidence only for their generated cases; duplicate `lookupswitch` behavior remains a conformance anomaly without a security sink.

No experiment in this campaign established native memory corruption, use-after-free, arbitrary native execution, or a cross-owner payload read through RTK-02. These absences are bounded test outcomes, not proofs of absence.

### Remaining coverage gaps and blocked oracles

- RTK-03 retained-library-state integrity is indeterminate after observer setup `6F00`; the already confirmed `C303` type violation remains valid.
- Reverse H05 short-declared/reference-actual forwarding did not reach a valid server-reference positive control; every tested setup returned `0300009000`. H02 also retains untested wrong-object native/owner sinks. Neither is declared safe.
- Fixed A1, B9, N5/H07, and cycle-breadth controls reported here are host-only. The vulnerable RTK-01/02/03/05 reproductions used normal ARM `max_crypto`; fixed physical acceptance must not be inferred.
- PIN retry/validated state and a reset precisely inside DELETE/GC were not exercised. Installed-instance/delete-related interaction inside a cycle was blocked by INSTALL `6A88`. H04 was not run without valid archived legacy state.
- GC/replacement checks were bounded at 16 replacements and are not exhaustive. Switch/malformed coverage was bounded to the recorded matrix and 100,000 deterministic inputs. No minimum allocation/method thresholds were searched.

### Final validation and state

- `./tools/fixture-path --verify` passed again: `FIXTURES:PASS files=93 jcalgtest=1.8.5 api_caps=48` (`artifacts/logs/review-20261207-fixtures-final.log`). All concrete artifact/build paths cited in this report were checked for existence; decisive raw responses and primary log/binary/CAP hashes were independently recomputed or reread.
- EE11 finished ISD-only, removed applet SELECTs returned `6A82`, and ISD/DF7E/GP health passed (`artifacts/logs/review-20261207-semantics-physical-cleanup-EE11.log`). It retains the coordinated vulnerable normal image and was released without flashing.
- F42D finished ISD-only with valid health and removed recovery-applet SELECT `6A82` (`artifacts/logs/review-20261207-recovery-cleanup-F42D.log`). Its coordinated B3 normal image was not flashed.
- Read-only 22A9 preflight preserved its three pre-existing packages/applets unchanged; it was not used for an assumed B9 test. No other token was modified. Since this campaign changed no firmware, no final flash-dependent `CYCLE:PASS` was required or claimed.
- Final process inspection found no active review emulator, monitor, watchdog, or campaign. Final Git status contains only the pre-existing/concurrent report/plan/`inbox/` changes plus this plan and result report; no product source, immutable fixture, requirement status, or commit was changed (`artifacts/logs/review-20261207-final-state.log`). Peer edits and untracked work were preserved.
