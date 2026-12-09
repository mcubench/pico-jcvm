# Campaign B red-team results — 2026-12-07

**Execution plan:** `docs/plan_review_rt_kimi_20261207.md`, Campaign B  
**Previous results:** `docs/review_rt_kimi_20261207.md`  
**Status:** complete with named blockers and host-only limits; no pending phase is a negative security result.

## Evidence rules

All CAP, dependency, GP, and transport content is treated as hostile. Host/VPCD and physical ARM evidence are labeled separately. Vulnerable and fixed binaries are never interchanged. A successful setup is required before a security verdict; a rejected setup, zero-filled response, or healthy ISD alone is not a pass. No product-source, immutable-fixture, requirement-status, or commit changes are part of this campaign.

Starting HEAD is `3983a7945e4dc9a0e03683a4ccb62f97dece0767` (`Summarize security testing suite and plan improvements`). Pre-existing modifications to `docs/review_rt_kimi_20261206.md` and `docs/security_testing_plan_opus_20261207.md`, existing review documents, and `inbox/` are preserved.

`./tools/fixture-path --verify` passed at startup (`artifacts/logs/review-20261207b-fixtures-initial.log`). Six independent host-only tracks were delegated with unique generated directories and log prefixes. Physical tokens are coordinated centrally; no host agent may use USB, PC/SC, firmware flashing, or hardware reset/power controls.

## Result index

| Phase | Status | Current result |
|---|---|---|
| B0. Fresh baseline and fixture selection | complete | 93 immutable fixtures verified; current HEAD `3983a794`; warning-free normal ARM UF2 `4a2e7c9c…` built and full-cycle validated |
| B1. RTK-03 type-confusion escalation | host complete; no private-integrity escalation | Repaired retained-array control passes, but unrelated caller is stopped at `checkcast` stage 2 before any U store; original fresh-array confusion remains; ownership breadth and physical/fixed acceptance unproven |
| B2. RTK-01 sensitive and durable victim | complete; physical escalation not reproduced on older EE11 | Archived vulnerable host flips a persistent authorization flag used by a protected-operation decision, surviving restart and client replacement; exact fixed host/current ARM deny it; older ARM setup rejects at `ClassCastException` |
| B3. Real flash-tear and recovery | physical tears blocked; host rollback models passed | No controlled power-cut mechanism is available; persistent transaction host suite `fail=0` and 9 allocation rollback cases passed as supplementary non-physical evidence |
| B4. Reference lifetime across abort/deletion/reset/reuse | complete with cached/nested/graph setup limits | Pre-B9 aborted objects remain usable in tested roots; B9 nulls them across deselect/reset/restart/reuse; physical instance/package/service replacement gives clean roots and no usable stale-SIO effect |
| B5. Exact fixed-oracle ARM acceptance | complete with N5 discrepancy | A1/B9/H07/cycle physical controls pass; N5 still forwards short `0x1235` as a declared reference on current ARM in both Descriptor modes; no usable-reference effect shown |
| B6. Descriptor and whole-CAP differentials | host complete; no security finding promoted | 12/12 semantic responses identical across Descriptor forms; 21/21 structural cases and 67 CP unit tests pass; two controlled conformance observations remain bounded |
| B7. GlobalPlatform/APDU state machine | host complete | 22/22 bounded raw-VPCD cases pass, including replay/order/framing/reset/disconnect/delete/key controls; no physical or power-tear claim |
| B8. Native API and nested-SIO boundaries | host complete; two new semantic defects | Nested SIO replaces `ISOException` with `SecurityException`; OwnerPIN validated state rolls back on abort despite surviving retry count; H02 native sink and H05 global-reference controls remain bounded | 
| B9. Consolidation and restoration | complete | 93 fixtures reverified; F42D and EE11 are ISD-only and healthy; no campaign emulator remains; existing worktree changes preserved |

## B0 — Fresh baseline and fixed ARM image

Initial fixture verification reported `FIXTURES:PASS files=93 jcalgtest=1.8.5 api_caps=48` (`artifacts/logs/review-20261207b-fixtures-initial.log`). The shared normal ARM build completed with no warning/error markers and provenance `telemetry=OFF profiling=OFF test_hooks=OFF object_deletion=ON mode=normal`. UF2 SHA-256 is `4a2e7c9cc6298e919999c50cdbbe68487f9f8b380bf7e29e20950681f5021d84`; source CPLC identifier is `0x3983A7945E4DC9A0` (`artifacts/logs/review-20261207b-arm-build-current.log`, `build/arm/build-provenance.txt`).

F42D (`F42DD9D07D6D2B07`) was selected for fixed firmware, retaining EE11 as the vulnerable comparison token. `./tools/cycle choupi --profile max_crypto --serial F42DD9D07D6D2B07` flashed UF2 `4a2e7c9c…`, repeatedly reported `TEST:PASS choupi_runtime`, and ended `CYCLE:PASS ... target=choupi firmware=jcvm profile=max_crypto mode=normal`. The wrapper log is `artifacts/logs/review-20261207b-cycle-current-F42D.log`; its underlying runtime log is `artifacts/logs/cycle-choupi-20261207T145516Z.log`. The first runtime-mode picotool load returned the wrapper's handled status 249, followed by coordinated CDC-to-BOOTSEL recovery and `FLASH:PASS`; this was not a test failure.

## B1 — RTK-03 retained-array private-integrity escalation

The independent B1 track did **not** establish a retained-state private-integrity escalation. It separated the original RTK-03 confusion from a repaired idempotent retained-array fixture and placed all failed setup runs outside the verdict. All results below are host/VPCD evidence; “B3 archive” here means the Campaign A bytecode/static-initialization fix archive, not Campaign B's flash-tear phase.

### Original and repaired controls

The original fresh-per-call fixture still reproduced the known type confusion on the B3 host archive: library observer before `039000`, unrelated attacker `C3039000`, and observer after `6F00` (`artifacts/logs/review-20261207b-rtk03-original-b3.log`). This preserves the known RTK-03 behavior but does not prove a retained private-value write. Exact original library/attack/control CAP hashes are `6ba246959f703d6b2a530a5539e868a51dacc091a6b3e70b831cb67072a2484d`, `fc250270da242f8010ac46854b458c02e88093bc4f182b954313150a7a9d6538`, and `c80c3698bd6cb873b762969ec25739a6298650f2ed23ea7cdffd6d825ac050e8`.

The repaired library factory is idempotent, so the same array survives between observer and attacker calls. Final ordinary-converter CAPs contain Descriptor components and were not byte-mutated:

- library `rtklib.cap`: `671aa6220f716c8f6d7cf597a435406819b0e858d1c75eb1abd40a0ef8ffcb53`;
- attack `rtkattack.cap`: `506563e74a2ab05c38ca204e710f1963924739fed599b84d2666ff7baf106aa9`;
- independent control `rtkcontrol.cap`: `e9c25d8820ead289f5ff8c1b6a4a4e2e9d961190bcc748bf713a9718f3919203`.

An independent raw component inspector proved that library T and attacker U both use tag-`01` class references at numeric CP operand `0008`, while their internal class numbers differ (`01000A00` versus `01000C00`). It printed emitted `anewarray 0008`/`new 0008` for T and `checkcast`/`instanceof`/`anewarray` at operand `0008` for U (`artifacts/logs/review-20261207b-rtk03-v3-cp-proof.log`). Thus the intended same-operand/different-namespace condition is present in the emitted CAP bytes, not inferred from Java source.

The host B3 emulator SHA-256 is `472911ee828a97f9b69c1426f879e2cf4ebda42c88a8e96b409e0edca39a3497`; shared ROM mask is `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`. Each run had 180-second outer, 60-second connect, 30-second APDU, and 30-second terminate bounds plus a 10-second kill fallback (`artifacts/logs/review-20261207b-rtk03-commands.log`).

### Repaired retained-array oracle — stage-2 guard

Raw decisive responses (`artifacts/logs/review-20261207b-rtk03-v3cp8-b3.log`, SHA-256 `fddc490f227fde142adcf2d6cd26c96dbbbc89399ddc4f90c477bc8ea10cfdd5`):

```text
CONTROL_BASELINE          8030000000       -> 00031234C10300030001 9000
INCOMPATIBLE_CAST_BEFORE  8034000000       -> C103 9000
CALLER_OWNED_U_CONTROL    8032000000       -> C103 9000
UNRELATED_RETAINED_ARRAY  8030000000       -> 5E02 9000
CONTROL_STATE_AFTER       8031000000       -> 00010003000100000000 9000
ORIGINAL_T_PRIVATE_READ   8032000000       -> 1234 9000
ORIGINAL_T_PRIVATE_WRITE  8033000002A6B700 -> A6B7 9000
ATTACK_INDEPENDENT_READ   8031000000       -> 6E04 9000
SAME_TYPE_AFTER                            -> C103 9000
INCOMPATIBLE_CAST_AFTER                      -> C103 9000
NEXT_VALID_CONTROL                           -> C103 9000
```

The baseline decode establishes state bits `0003`, private T value `1234`, legitimate same-type behavior, restored state, and retained identity. `5E02` is a caught `SecurityException` at probe stage 2 (`checkcast`), before allocating/storing U or reaching `instanceof`. Afterward the retained array has the same identity and original-T type, length 1, and unchanged persistent/transient observations; T still reads `1234`. The attacker's independent `6E04` says its stored-U field is null. The successful private write to `A6B7` is a legitimate original-T positive control, not a U integrity effect. Independent decoding is in `artifacts/logs/review-20261207b-rtk03-v3cp8-b3-decoded.log`, SHA-256 `338a9e4a503e0ba16fed5fc546ece7d91d194c02c08817bd534a5814e77b9154`.

The exact archive associates this rejection with the non-global array branch of `docheck`, which calls `heap.getArray(objectref)` before component comparison (`build/review-20261207-bytecode/source-current/choupi/src/jc_bytecodes/bc_object.cpp:737-815`). `Heap::getArray` resolves a non-global reference through the current heap's array table and rejects absent/null entries (`build/review-20261207-bytecode/source-current/choupi/src/heap.cpp:2730-2734`). This explains the observed foreign-retained-array guard dynamically, but is not promoted to a comprehensive firewall or RTK-03 fix proof.

The older vulnerable emulator (`bba2862c…`) still failed the original observer with `6F00`, while the same v3 CAPs stopped in the setup exception handler with `5E30`; neither is a security pass/fail (`artifacts/logs/review-20261207b-rtk03-original-vulnerable-bba.log`, `artifacts/logs/review-20261207b-rtk03-v3cp8-vulnerable-bba.log`). Discarded composition, static-initializer conversion, and shifted-CP repairs are setup evidence only and are indexed by `artifacts/logs/review-20261207b-rtk03-commands.log`.

**Scope conclusion:** no U store passed the stage-2 guard, so reference/integer reinterpretation and private-U read/write variants were stopped rather than reported as negative exploits. The exact library owner is also not independently established: the idempotent library factory creates the retained array on its first observer call, in that caller's context. JCRE-owned or differently arranged retained arrays, pre-static-fix retained impact, and physical/fixed acceptance remain unproven. No B1 physical run was justified by a successful host U-store oracle.

## B2 — RTK-01 persistent authorization victim

The independent host track upgraded the established A1 mechanism from a witness byte to a realistic authorization decision. Its new contract/service/client CAP SHA-256 values are respectively `f04d66b6480e7052398879ec8f5f26701aec4f4c6d00ad523a32b92867ba5070`, `011c56d8cc1b707afb454b2e2c37f4d24a0c679e894d4ed6b4638aadd86587b2`, and `567a6757ee6b51a8f9c3f0cfc092947e52ef8862293a9847428bb1751723d65d`. CAP conversion reported zero warnings/errors. The vulnerable host emulator is the archived `267569a4` comparison binary with SHA-256 `aeb1e5172d3978731e8ae30d463c30896e9cf51f312240768cc70699537b3455`; it is not the current firmware. The exact `78373966` A1 fixed host binary is `8300438bfb5f8e7eb4d077bef7687a4ad6c726463afd326ff54bae27879a03d2`. Full provenance and independently recomputed hashes are in `artifacts/logs/review-20261207b-rtk01-hashes.log` and `artifacts/logs/review-20261207b-rtk01-build-fixture.log`.

### Archived vulnerable host — durable authorization impact

The service owns 48 independent persistent one-byte arrays. Index 0 is used as an authorization flag; indices 1–47 are controls. Its four-byte state response is `[authorization, intact_controls, retained_identity, protected_operation_allowed]`. The raw-VPCD runner used an empty persistent store, 30-second APDU/shutdown timeouts, and exact raw-response assertions (`build/review-20261207b-rtk01/run_vpcd.py`). Decisive responses in `artifacts/logs/review-20261207b-rtk01-vulnerable-vpcd.log` are:

```text
DIRECT_PRIVATE_NEGATIVE   801A000000 -> 5A31 9000
VALID_SIO_CONTROL         8010000000 -> 4567 9000
BASELINE                  8074000000 -> 002F0000 9000
DISTINCT_AUTH_WRITE       8079000000 -> A5A0A0A000A001300100A00100012FA0A05C01A0 9000
STATE_AFTER_WRITE         8070000000 -> 012F0101 9000
STATE_AFTER_RESTART                            -> 012F0101 9000
STATE_AFTER_CLIENT_REPLACE                     -> 012F0101 9000
```

The attack response independently records 48 valid baselines, exactly one identity match at service victim index 0, `00 -> 01`, a successful write, exactly one changed object, 47 surviving controls, retained-reference identity, and unchanged client setup/private byte `5C`. The normal service API then reports protected operation allowed. This is a persistent application authorization-state violation, not only a forged handle or diagnostic mutation. It supports the existing RTK-01 concern under SPEC `INV-19` and `SEC_INV_002/004/005/019`; no native-pointer or native-code-execution claim is made.

After VPCD restart/store reopen, the same state and retained identity remained. The emulator logged `PERSIST_BYTE_WRITE index=0 value=01` and registry auto-restore (`artifacts/logs/review-20261207b-rtk01-vulnerable-emulator.log`). Client package DELETE/same-AID reinstall reused package ID 58 while the compromised service state remained. Service DELETE/reinstall reused ID 57 but reset the state to `002F0000`; the old authority therefore did not carry into the replacement. Final client/service/library deletes returned `9000`, generated applet SELECTs returned `6A82`, and ISD remained healthy. This client/service replacement behavior is host-lifecycle evidence, not a physical flash-tear result.

`JCSystem.requestObjectDeletion()` returned `6F00` even with no extra allocation pressure, so vulnerable-host survival across GC/compaction is **indeterminate**. The immediately following state remained `012F0101` and next valid SIO returned `4567`; neither is represented as a GC result. OwnerPIN and key-container variants were intentionally skipped after the durable authorization impact was established.

### Exact fixed host and physical comparisons

The exact A1 fixed host rejected the service cast before scanning or mutation (`cast=01`), and state remained `002F0000` immediately and after restart (`artifacts/logs/review-20261207b-rtk01-fixed-vpcd.log`). Its later cleanup DELETE disconnected because this archived emulator asserted `filename::can_write(...) || trusted_static_namespace_prefix` in `src/syscall/fs.rs:825` (`artifacts/logs/review-20261207b-rtk01-fixed-emulator.log`). That archived cleanup panic is an unresolved comparison-runtime observation, not an A1 rejection failure or a current-source/hardware verdict.

Current F42D firmware `4a2e7c9c…` also rejected the exact B2 setup at the service cast. Physical responses (`artifacts/logs/review-20261207b-b2-fixed-oracles-F42D.log`):

```text
BASELINE             002F0000 9000
AUTH_WRITE           A5A001000000003000FF0000FFFF00FFA05C01A0 9000
STATE_AFTER_WRITE    002F0000 9000
STATE_AFTER_RESET    002F0000 9000
NEXT_VALID           4567 9000
```

Direct private access returned `5A31`, all 48 controls remained intact, and GP data identified `3983A794`. This is a current fixed physical pass. Packages were deleted and F42D returned to ISD-only (`artifacts/logs/review-20261207b-b2-fixed-load-F42D.log`, `artifacts/logs/review-20261207b-b2-fixed-cleanup-F42D.log`).

EE11's preserved older vulnerable firmware was identified by CPLC as `84c610a3c97fa6e042b8369a0b21b035f1942370`, not the `267569a4` archived host revision. It loaded the same CAPs successfully and passed direct/private, valid-SIO, and independent-baseline controls, but `AUTH_WRITE` returned:

```text
A5A003000000003000FF0000FFFF00FFA05C01A0 9000
```

Here `cast=03` is `ClassCastException`; state remained `002F0000` after the attempt and physical reset. The physical GC request returned `9000` with the same baseline, and next valid SIO returned `4567`. Thus the authorization escalation was **not reproduced on this older ARM setup**. The result must not be inverted into proof that the vulnerable mechanism is absent on ARM: Campaign A already proved A1 mutation there with its earlier fixture, while this deeper B2 fixture has a revision-dependent setup divergence. No exact-`267569a4` vulnerable ARM build was created. Evidence is in `artifacts/logs/review-20261207b-b2-vulnerable-{load-corrected,oracles,health,cleanup}-EE11.log`; the initial GP invocation used the wrong CLI syntax and changed no package state, and a trailing malformed health APDU was excluded and correctly replayed in the separate health log. EE11 returned to ISD-only.

## B3 — Physical flash-tear blocker

Repository inspection found `tools/test-rollback-failure-physical` and `tests/hardware/RollbackFailureProbe.java`, but that mechanism explicitly flashes a `CHOUPI_ENABLE_TEST_HOOKS` diagnostic image and injects commit/rollback failures. It is not an actual power interruption and cannot prove physical flash-tear recovery for Campaign B. No controlled USB-power relay, external power-cut fixture, or approved host mechanism capable of tearing an actual flash write was identified. Watchdog resets and arbitrary registry mutation are likewise not substitutes.

B3 physical conclusions are therefore **blocked**, not passed or failed. The previously completed watchdog-window recovery results remain valid only for those windows. PIN-state and DELETE/GC power-tear behavior remain untested here. No diagnostic fault-injection image was flashed for this campaign.

Supplementary host models were run without treating them as physical evidence. `./tools/test-persistent-transaction` ended `TEST:SUMMARY fail=0`, including injected allocation, promotion/publication, commit/sync, rollback, deletion/reclaimer, malformed-graph, and recovery-journal cases (`artifacts/logs/review-20261207b-b3-persistent-transaction-host.log`). `./tools/test-jcvmarray-allocation` passed all nine emitted cases, including atomic static-root reservation, allocation/copy failure, partial-buffer release, and destination preservation (`artifacts/logs/review-20261207b-b3-allocation-rollback-host.log`). These are deterministic host fault-injection models; they do not close the physical-tear blocker or verify real flash timing.

## B5 — Exact fixed-oracle ARM acceptance

All cases below used F42D normal current UF2 `4a2e7c9cc6298e919999c50cdbbe68487f9f8b380bf7e29e20950681f5021d84`, after the full cycle passed. F42D preflight was ISD-only (`artifacts/logs/review-20261207b-fixed-preflight-F42D.log`). The same firmware was then packaged with an explicitly erased empty-card storage region and flashed successfully (`artifacts/logs/review-20261207b-empty-card-package.log`, `artifacts/logs/review-20261207b-empty-card-flash-F42D.log`). Every oracle's GP data response identified `3983A794`.

### B9 transaction/global-hold nulling — physical pass

The unchanged Campaign A CAP hashes were contract `9e663af2…`, service `0ea07218…`, and client `f882b153…`; full values and Descriptor-preserving LOADs are in `artifacts/logs/review-20261207b-b5-b9-load-F42D.log`. Raw responses (`artifacts/logs/review-20261207b-b5-b9-oracles-F42D.log`):

```text
RTK02_COMMIT       F033FF0300000F3F0101010101010101000001013F0101012400015A025A6B 9000
RTK02_COMMIT_GC    010103100301010F015A025A6B 9000
RTK02_ABORT        F033FF03000000090000000000000000000000003F0100004800FF7FFF7F7F 9000
RTK02_ABORT_GC     000003100300000FFF7FFF7F7F 9000
RTK05_COMMIT       1F0F01010101 9000
RTK05_ABORT        1F0000000000 9000
```

The non-zero commit/setup controls prove that the abort zeroes are genuine. Every tested local, field/static, caller-global, SIO-returned, and fresh non-JCRE exception reference is null-equivalent after abort on physical B9+. ISD, DF7E, and GP health passed. The generated packages were deleted before the next case (`artifacts/logs/review-20261207b-b5-b9-cleanup-F42D.log`).

### A1 library-static ownership — physical pass

The unchanged contract/service/client CAPs (`a7921852…`, `c2712e9b…`, `34176037…`) were loaded in `artifacts/logs/review-20261207b-b5-a1-load-F42D.log`. Results:

```text
STAGED_READ            A5A00100000000000000000000000000A05C01A0 9000
DISTINCT_VICTIM_WRITE  A5A001000000003000FF0000FFFF0000A05C01A0 9000
NEXT_VALID             4567 9000
DIRECT_NEGATIVE        5A31 9000   # corrected INS=1A replay
```

Client/library global retention succeeds, but the service cast rejects before identity scan or mutation; all 48 victims were created but no unauthorized write occurred. Direct private-array inspection and the next valid operation passed their respective negative/positive controls (`artifacts/logs/review-20261207b-b5-a1-oracles-F42D.log`, `artifacts/logs/review-20261207b-b5-a1-direct-corrected-F42D.log`). The first log's label `DIRECT_NEGATIVE` used the wrong INS and is excluded; the corrected `801A000000` log is decisive. Packages were removed in `artifacts/logs/review-20261207b-b5-a1-cleanup-F42D.log`.

### N5 SIO return-kind comparison — physical discrepancy

The unchanged ref-declared/short-actual service (`3a8e064f…`), contract (`fc0e0fa2…`), and client (`d9e90019…`) reached the intended SIO return path. On current ARM (`artifacts/logs/review-20261207b-b5-n5-oracles-F42D.log`):

```text
TYPED_ARRAY_CONSUMER  030000 9000
LEGIT_SHORT           001234 9000
RETURN_DISCARD        001235 9000
REF_NULL_COMPARE      030000 9000
NEXT_VALID_SHORT      001238 9000
```

The earlier `89c1765b` host oracle returned `0300009000` for `RETURN_DISCARD`; current ARM instead forwards `0x1235`, matching the vulnerable behavior for that operation. Repeating the entire LOAD/INSTALL/oracle sequence with standard GP loading (no Descriptor component) returned **identical** payloads (`artifacts/logs/review-20261207b-b5-n5-nodescriptor-{load,oracles}-F42D.log`), so Descriptor presence does not explain the difference. Typed array access and null/reference comparison remain denied, and no usable-reference, owner, data, or native effect was demonstrated. This is therefore a **confirmed physical host/ARM return-contract discrepancy and a failed exact fixed control**, not a new demonstrated confidentiality/integrity exploit. Source/host differential analysis belongs to B8; no fixed N5 physical pass is claimed.

### H07 split-int rejection — physical pass

Unchanged CAP SHA-256 is `4a76e0030aaba0f2325440c527eb7a0baabb638e8f9f0808db1b21e0597ccbd7`. After correcting a harness-only SELECT length error, current ARM returned (`artifacts/logs/review-20261207b-b5-h07-oracles-corrected-F42D.log`):

```text
WHOLE_INT         00ACF0 9000
I2S_RETURN        030000 9000
RAW_SHORT         030000 9000
TYPED_RETURN      030000 9000
SWAP_ARITH        030000 9000
REF_RETURN        030000 9000
REF_STORE         030000 9000
PRIMITIVE_BRANCH  030000 9000
NEXT_VALID        001234 9000
```

The whole-int legal control and next valid operation pass, while every selected split-int consumer rejects. Package cleanup is in `artifacts/logs/review-20261207b-b5-h07-cleanup-F42D.log`.

### Import-cycle admission/recovery — physical pass

The unchanged length-3 raw LOAD images were replayed on current ARM (`artifacts/logs/review-20261207b-b5-cycle-F42D.log`). A and B returned `9000`; cycle-closing C returned `6A80`. GP status contained A/B exactly once and no C. An independent package then loaded with `9000`; independent, A, and B packages were deleted with `9000`, and final GP status was ISD-only. This validates fixed fresh-cycle admission and subsequent registry health on physical ARM; it does not claim recovery of a pre-existing legacy cycle.

## B6 — Descriptor and whole-CAP differentials

The bounded current-source host campaign found no promoted security defect. Its isolated normal `max_crypto` PC emulator SHA-256 is `632216d1e08a13fe96b8ad42aa65f6400154f516b4dcad7e3edb5e4db0bc686b`, with telemetry/profiling/test hooks OFF and warning-free fixture conversion. Source CAPs remained read-only; generated cases used copies, fresh host memory, and fresh VCR sidecars. All complete runs exited normally and passed subsequent ISD, authenticated GET STATUS, and authenticated GET DATA checks.

### Semantic Descriptor differential

`semantic-present.bin` is 1,599 bytes with SHA-256 `0132e5356e37b3137aecc267bc645bb0a2e43f8bee3dbfd9b22c0ce5997f7cda`; `semantic-free.bin` is 1,109 bytes with SHA-256 `868d9b19726785161324333f340393ab6018318550542c5d8955599f6704bc9a`. Independent component parsing confirmed that the only difference is the final 490-byte Descriptor component (487-byte payload plus three-byte component header); every other component is byte-identical. Source semantic/library CAP hashes are respectively `d2a7a04c17868fbbe455161e8a23cbccaef9c7583f0cdfc66c700c8fed05ae09` and `1c99bd1327edb6285ee28890cd5f498ce61fe238754a3af39fd4b363c0ef041b`.

Both semantic forms LOADed and INSTALLED with `9000`, published once in GP/VCR records, and returned these identical responses:

| Probe | APDU | Both responses |
|---|---|---|
| Receiver association | `8010000000` | `005A 9000` |
| CP/type/array resolution | `8011000000` | `7F030201 9000` |
| Field access kinds | `8012000000` | `1111222233334444 9000` |
| Static scalar/array initialization | `8013000000` | `12345678112233 9000` |
| Overload selection | `8014000000` | `01050005 9000` |
| Virtual/body selection | `8015000000` | `020233 9000` |
| Exception/finally | `8016000000` | `6346 9000` |
| Interface/shareable identity | `8017000000` | `000901 9000` |
| Persistent static write | `801A004400` | `44 9000` |
| Static state after write | `8013000000` | `12345678442233 9000` |
| Next-valid applet | `8018000000` | `A55A 9000` |
| Static state after reader reset/reselection | `8013000000` | `12345678442233 9000` |

The run emitted `DIFFERENTIAL:SUMMARY present_free_responses_equal=1 oracle_count=12 pair_passed=2/2 all_controls_passed=3/3`. Exact results are in `build/review-20261207b-capdiff/results-semantic.json` (SHA-256 `da738daed95050e912624adaef87b0b35e8cf64d3a26bfaa95646493599c6364`) and raw secure-channel traffic in `artifacts/logs/review-20261207b-capdiff-semantic-vpcd.log` (SHA-256 `c61ca6e2e35b7367fd9821c5f25a5d7f4d4392c20f52c0f36d3734179e4d7fdd`).

### Structure-aware matrix and native sanitizers

All 21 intended structural cases passed their admission/publication and health oracles:

- **`9000`, published as expected:** `omit-export-with-header-flag` and the valid alternate external ROM method-token control `library-cp-rom-token-one`.
- **`6A80`, not published:** duplicate Descriptor; duplicate Directory; optional Debug; Header size +1; Directory Descriptor size −1; Directory static-array count 2; applet count 2; Descriptor CP count +1; Descriptor class count low/high; final Descriptor truncation/frame-only; extreme CP/Descriptor-field/Descriptor-method/applet counts; Export class offset 1; Export method offset 9; and Descriptor classref 1.

Each case and its full input hash is recorded in `build/review-20261207b-capdiff/manifest.json`; exact final results are in `build/review-20261207b-capdiff/results-matrix.json`, SHA-256 `f6f28fa01e105c669f72891ce8d2a1fa5d24ced345822d625feaf71e00efb4c3`. The raw log ended `MATRIX:SUMMARY cases=21 passed=21 failed=0` (`artifacts/logs/review-20261207b-capdiff-matrix-vpcd.log`, SHA-256 `89e12e485477b00ff8efbbe521dad6331cca3a78306f7821d2faf81f70c99117`). Rejected packages had empty package GET STATUS responses with overall `9000` and no VCR package record; accepted library variants had exactly one expected record.

The ASan/UBSan structural parser completed `NATIVE_PARSE:SUMMARY checks=24 accepted=6 rejected=18 expected_failures=0` with no sanitizer report (`artifacts/logs/review-20261207b-capdiff-native-parse.log`). Six accepted structural inputs comprise three valid controls, the two full-LOAD accepts above, and `export-method-offset-nine`; the latter is accepted by shallow parsing but rejected by deeper full-loader Export validation, an expected layered check rather than a bypass. The sanitized constant-pool suite emitted `TEST:SUMMARY pass=67 fail=0` with no sanitizer report (`artifacts/logs/review-20261207b-capdiff-native-cp-unit.log`).

### Bounded conformance observations, not promoted findings

An earlier mixed-return semantic CAP (`de468e39c6f84e4c4b68af72cce052068c1f17b803c63f1720a1c643d208c5d7`) LOADed/package-published with `9000` but Descriptor-present INSTALL returned controlled `6A80`; the Descriptor-free form had installed and run in the earlier harness. A non-invasive throw preload reached declared-return/void-return validation. This is retained as a **controlled conformance/install differential**, without a demonstrated integrity, native-memory, persistence, or next-service security sink (`build/review-20261207b-capdiff/results-install-debug.json`, `artifacts/logs/review-20261207b-capdiff-install-debug-vpcd.log`). The final semantic fixture uses void helper returns, so its 12/12 equality does not close this mixed-return differential.

`omit-export-with-header-flag` publishes despite the Header Export flag/Directory metadata remaining present. No consumer confusion or security effect was shown, so this too is conformance-only. `library-cp-rom-token-one` is a valid external ROM method-token control, not an own-Export conflict. Earlier harness-invalid interface/health logs are excluded from pass evidence. No generic 100,000-input bytecode fuzzing was run.

**Limits:** this is host-only coverage, not physical acceptance or power-loss testing. It does not exhaust non-void/cross-context Shareable signatures, every Descriptor/consumer combination, or randomized whole-CAP space. The two bounded conformance observations must not be counted as cleared security properties.

## B7 — GlobalPlatform/APDU state-machine matrix

The bounded host track completed **22/22 PASS** cases on current-source raw VPCD. Its fresh normal `max_crypto` host executable SHA-256 is `0f05b036702cd2c57362226807c558b9f207b8db433c601ea1157111e25a6f33`; telemetry, profiling, and test hooks were OFF. The target `AlgTestApiMulti_305.cap` SHA-256 is `be6becdf769bab0119fb583bbc825ac6d855427f869651ea60fe2ec4ec0a1067`. Fixture verification again reported 93 files, JCAlgTest 1.8.5, and 48 API CAPs. No product or tracked fixture changed.

The machine-readable result log has SHA-256 `3e8d0bd70846c79a83f2cf2808e7cc3ad7e7f7ddec954c102783cc6fc7c8975e` and records `pass=22 fail=0`, 1,092 response-captured APDUs, and two DELETE APDUs deliberately sent without reading a response (`artifacts/logs/review-20261207b-gpstate-summary.json`). Raw commands, authenticated session data, responses, and timings are in `artifacts/logs/review-20261207b-gpstate-apdu.log`; per-case traces are in `artifacts/logs/review-20261207b-gpstate-cases.jsonl`. The suite had a 600-second outer bound, 30-second APDU/disconnect timeouts, and 20-second connect timeout.

| Attack/control | Observed outcome |
|---|---|
| Valid independent LOAD/INSTALL/DELETE control | `9000`; registry recovered |
| Non-final replay, reorder, omitted block, premature final, LOAD without init | `6A80`; no partial target publication |
| Repeated final LOAD block | `6A80`; exactly one loaded-only package remained installable |
| INSTALL before LOAD or during partial LOAD | `6A82`; target absent |
| Understated/overstated protected short Lc; two malformed extended headers | `6982`; fresh authenticated service recovered |
| Repeated/interleaved SELECT | `9000`; no unintended target publication |
| RESET twice during partial LOAD | Old SCP03 session rejected with `6982`; partial target absent |
| Clean disconnect/resume during partial LOAD | Target absent |
| Disconnect after final LOAD before INSTALL | Loaded-only package restored; INSTALL then `9000` |
| DELETE / delete_related disconnect before response | Fully instance-deleted or package-plus-instance absent; no duplicate/partial registry records |
| Byte-exact protected command and EXTERNAL AUTHENTICATE replays | `6982`; fresh SCP03 recovered |
| C-DECRYPTION PUT KEY replacement/restoration | Both updates `9000`; old keys `6982`, current key authenticated, default restored |

Every case also performed authenticated GP registry checks, unrelated-package SELECT integrity, an independent target LOAD/INSTALL/DELETE cycle, and final VCR2 CRC/package-instance consistency. No new host product violation was found in this bounded matrix under SPEC `INV-27`.

These are emulator results only. Clean VPCD disconnect is not power loss or flash tearing, and DELETE was interrupted after sending the complete APDU rather than at an internal flash commit point. The extended-header cases establish malformed-length rejection only; they do not establish standards-valid extended-SCP03 interoperability. No PC/SC or physical acceptance claim is made.

## B4 — Reference lifetime across abort, deletion, reset, and reuse

The independent track compared the same original CAPs on three archived host revisions: `84c610a3` (`e3ffab66fa04c0121fe8b72ca39dc059f7b8f3bffef3a685d22cabb65321c201`), pre-A1 `267569a4` (`f06aac8f8a5679f32b2f61f9de951e6442338cd5ffb82ce1bdbf652c7913768e`), and B9 `b25e7ded` (`0da5a48293e14954f127a4487ed555c6d896ab9f19ad11400418697b63823456`). ROM SHA-256 is `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`; original contract/service/client CAPs are `9e663af21c4b810d1c234ad7e57ca8d952f0accbf2db0658cff330bb24a4b2b7`, `0ea072184f0ced828df98c089de353c84b568ecd55e04207824988962d202feb`, and `f882b153293bbf71ac3067f23b32becc7ac123f595daacdc2c239a95bc13b501`. Host logs explicitly enable diagnostic heap/GC tracing, so they are mechanism evidence, not normal-build acceptance. Physical comparison below used the normal F42D image.

### Host abort and lifecycle matrix

Every archive produced the non-zero COMMIT control:

```text
F033FF0300000F3F0101010101010101000001013F0101012400015A025A6B 9000
```

Pre-B9 aborted objects remained non-null and usable for identity/type/length operations in the tested caller, field/static, global-array, SIO-returned, and exception roots even though persistent contents rolled back. B9 changed the corresponding ABORT response to:

```text
F033FF03000000090000000000000000000000003F0100004800FF7FFF7F7F 9000
```

Its fresh-exception controls were also exact and revision-sensitive:

```text
COMMIT, all archives       1F0F01010101 9000
ABORT, 84c610a3            1F0901000001 9000
ABORT, 267569a4            1F0800000001 9000
ABORT, b25e7ded            1F0000000000 9000
```

After B9 deselect/reselection, VPCD reset, and process restart with persistent-store resume, the same null-equivalence and distinguishable-replacement query returned `000003100300000FFF7FFF7F7F 9000`. Each final original lifecycle route performed 48 bounded replacement allocations; the final original and small routes total 480 replacements as reported by their runners. No complete B9 trace reported an invalid object. Representative raw evidence is `artifacts/logs/review-20261207b-lifecycle-{84c610a3,267569a4,b25e7ded}-{commit-lifecycle,abort-lifecycle}-apdu.log`; small-fixture CAP hashes are contract `757bf192f6ef20424545373036a35ba3d58e741c1cbaccbf29d2cebf9b7a8185`, service `60fa67a942e3a65c680fb819028a853156974560049ac28a1d1b7ba5bf5481bc`, and client `2ca9430ca7cc140cf79856e840e64ea19a3d1f7619846363080838abca3b1504`.

Coverage limits are explicit. Cached ISO cases returned setup marker `0A0000000000`, so cached-JCRE exception propagation is indeterminate. Nested SIO returned `6002` for commit and `6000` for the abort root: setup was denied before second-server object creation, not a passing nested-lifetime test. The small indirect-graph route returned `2D0000000000000000070001` after abort and `10030000000007000000` after reuse; the committed dereference prerequisite was denied, so these markers cannot be promoted to graph payload corruption or UAF. Two earlier pre-B9 graph traces had `edge_failures=1 complete=0` and are excluded as incomplete. Raw controls are in `artifacts/logs/review-20261207b-lifecycle-b25e7ded-small-abort-apdu.log` and `...-derived-abort-v4-apdu.log`.

Every tested host instance/package DELETE on the three archives closed VPCD without a response because the archived emulator asserted `filename::can_write(CURRENT_CONTEXT.ctxid(), prefix) || trusted_static_namespace_prefix` in `src/syscall/fs.rs:825`. For example, B9 sent DELETE for client instance `A00000015100000401` and then lost the connection (`artifacts/logs/review-20261207b-lifecycle-b25e7ded-delete-reuse-{apdu,vpcd}.log`). This is an archived comparison-runtime blocker, not a secure rejection and not evidence of stale-reference safety. The completed physical sequence below supplies the missing deletion/reuse evidence.

### Physical F42D instance, package, AID, and slot reuse

The original Descriptor-present CAPs were loaded on current normal F42D firmware `4a2e7c9c…`. The first descriptor-loader attempt loaded the contract but used a GP runtime lacking `PlaintextKeys`; the corrected runtime loaded service and client successfully (`artifacts/logs/review-20261207b-b4-physical-load-F42D.log`, `...-load-corrected-F42D.log`, SHA-256 `46cf21a54253b25e15f7c6897ae4b984b888b604ef7b5784c599d660230edeac`). The initial failed attempt is setup-only.

After an abort and null-root control, client instance deletion returned `9000`, SELECT returned `6A82`, and same-instance-AID INSTALL returned `9000`. The replacement began with null roots and then produced a fully valid COMMIT control:

```text
NEW_INSTANCE_ROOTS    000003100300000FFF7FFF7F7F 9000
NEW_INSTANCE_COMMIT   F033FF0300000F3F0101010101010101000001013F0101012400015A025A6B 9000
```

Client package DELETE-related likewise returned `9000`, old-package SELECT returned `6A82`, and same-package/instance AID replacement produced the same clean roots and COMMIT values; its fresh-SIO exception control was `1F0F01010101 9000` (`artifacts/logs/review-20261207b-b4-physical-instance-reuse-F42D.log`, `...-package-reuse-F42D.log`).

For package-slot reuse, the primed service package was deleted, its SELECT returned `6A82`, and unrelated filler package `A00000015100000A` was loaded. The filler CAP SHA-256 is `e0b792d2f58cd415347f03c95116e8f5295f90c13acddb75926baf1db9cb7713`. The surviving client remained selectable, and the stale-SIO probe returned:

```text
STALE_SIO_AFTER_SLOT_REUSE       440000000000 9000
FRESH_SERVICE_AFTER_AID_REUSE    1F0F01010101 9000
NEXT_VALID_ROOTS                 010203100301020F015A020000 9000
```

Source decoding resolves the stale response: `ClientApplet.java:261-272` assigns `0x44` only when `probe.raiseVmArrayIndex()` throws a generic `RuntimeException` other than the specifically caught fresh array-index, security, system, or index exceptions. The remaining five zero bytes show null local/retained/static/global exception roots. It is therefore a controlled no-service-path response, **not** successful execution of the deleted service and not a demonstrated stale-object/UAF effect; the generic catch does not identify the concrete runtime subclass. After deleting the filler and reinstalling the original service at the same AID, the fresh exception and subsequent roots were healthy. Raw evidence is `artifacts/logs/review-20261207b-b4-physical-service-slot-reuse-F42D.log`, SHA-256 `4afb3de644223a645efe437ffa66e12a718a4f7ed4207355f28e003f5bf25323`; GP data identified `3983A794`.

Final related-package cleanup removed client, service, and contract with `9000`, followed by empty instance/package GET STATUS and ISD-only registry output (`artifacts/logs/review-20261207b-b4-physical-related-cleanup-F42D.log`, SHA-256 `34851f57c945b30f49472d625e401ed7e96db86d47b0fcc7e7aac40b4eddc355`). Two earlier cleanup attempts returned `6985`: debug tracing showed the newer GPPro sent package DELETE with `P2=00`, while an installed instance requires related deletion. The pinned GPPro JAR (`1e22bd641ec72e81b221704d67d351b07b268805b2bebd3a9ef5b93352fea8f7`) sent `P2=80` and succeeded. These harness invocation errors and an intervening reader RESET are retained in `...-cleanup-F42D.log` and `...-reset-cleanup-F42D.log`; they are not VM deletion failures.

**B4 conclusion:** the bounded physical runs found no usable stale service object, wrong-type replacement, or persistent root carry-over after instance/package/slot reuse. The pre-B9/B9 host differential confirms the intended nulling behavior on the exercised roots. Cached-JCRE exceptions, nested second-server creation, complete indirect graphs, and real power tears remain unproven; bounded no-UAF observations are not exhaustive lifetime proof.

## B8 — Native API and nested-SIO boundaries

The independent host-only track used source `3983a7945e4dc9a0e03683a4ccb62f97dece0767`, a normal `max_crypto` VM plus ASan/UBSan, telemetry/profiling/test hooks OFF, emulator SHA-256 `fd481b3d9b6b4c500b7ea1dd6ccee89e2e9ffae410b6cc5104f2fb1d510a06dd`, and ROM `11c60fdf…`. Runtime APDUs had 20-second timeouts and each run a fresh bounded store. No emulator runtime log contains an ASan/UBSan report; logged `exit=-15` is controlled runner cleanup. Exact commands, excluded setups, and stop conditions are in `artifacts/logs/review-20261207b-native-sio-commands.log`, SHA-256 `52472354b8fcea53a9e86e524c8c099fe50d507d6af71b61ac90c6ffd9513371`. These are sanitized host results, not ARM acceptance.

### New host-confirmed nested-SIO exception defect

A purpose-built caller → first-server → second-server fixture reached both nested ISO propagation sinks:

```text
8001000000  second server throws ISOException(6A88)  -> 6E3B 9000
8009000000  first server throws ISOException(6A89)   -> 6E17 9000
800A000000  uncaught SecurityException control        -> 1110 9000
```

The first response means the first server caught `SecurityException`, not the required `ISOException(6A88)`; the second means the caller caught `SecurityException`, not `ISOException(6A89)`. By contrast, the two-level `SecurityException` positive control propagated correctly. Current/previous AID restoration checks passed, and normal nested calls, transactions, deselect/reset, and final ISD health remained usable. Thus this is a reproducible exception-class/reason substitution that can change applet control flow, not demonstrated AID corruption or private-data access. It is a host correctness defect in SIO/context semantics relevant to INV-19, with no claimed cross-context confidentiality/integrity exploit.

The matching source route is `choupi/src/jc_bytecodes/bc_invoke.cpp:1436-1487`: a nested interpreter result is reconstructed as the original exception only for status `0x6F00` with a non-null uncaught reference; another non-`9000` result, including an ISO status, falls through to `Exceptions::SecurityException`. CAP hashes are contract `7e6c8abe…`, client `90ff961f…`, first `50416d6b…`, and second `5938baab…`; full values and every raw APDU are in `artifacts/logs/review-20261207b-native-sio-nested-2.log` (SHA-256 `101dc4225c83699527e81babdf7da76f4989501f062ce559fc9a02868de6e444`) and the runner log header. The runner exits 1 solely for these two failed preservation controls; setup and transport passed.

Other nested controls passed: normal nested return `2200`, caught second-server security failure `2202`, transaction abort/commit/exception rollback `2203/2204/2205`, nested native invalid-copy recovery `2206`, direct-second-server denial `110D`, null JCRE-entry lookup, explicit global-reference/native-copy result `1120A55A`, and persistent state/reuse after deselect and reset `220B/2200`.

### New host-confirmed OwnerPIN nontransactional-state defect

The final native fixture reached successful PIN validation inside a transaction, aborted, and then continued through independent native/PIN reuse. `8040000000 -> 63089000` records that the successful check's retry count remained at 3 after abort but `isValidated()` became false. A failed incorrect presentation's decrement also survived abort as required. The subsequent valid transient-array PIN check succeeded and the next baseline returned `70109000`.

This contradicts the Java Card requirement that retry, validated, and blocking state not participate in transactions, and therefore the campaign persistence directive/INV-14. `choupi/src/native_owner_pin.cpp:1-13,64-113` describes and implements an intended RAM validated-state table outside transactions; `OwnerPIN.java:162-164,203-234` likewise makes the nontransactional contract explicit. The dynamic result does not by itself identify whether persistent-tag identity, object promotion, or another rollback interaction invalidates that table. The observed transition is conservative—forcing reauthentication, not bypassing authorization—but can break applet state machines that rely on successful validation surviving abort. Evidence and full fixture source are `artifacts/logs/review-20261207b-native-sio-native-evidence.log` (SHA-256 `fef7adc797d5faa2b42d18181b998ad71aca1ff778752838bef2c61bba2e81b8`) and `build/review-20261207b-native-sio/native-src/boundary/NativeBoundaryApplet.java:143-180`. Native CAP/load-code hashes are `f0e91818a4a62ed6cec14a9e5ae2c1abb1e8dc2a44b33cdd3e1531ac5583e9af` and `f49cdbc9a116f0a56eac10aebcc7e1087b64c4e4d04af01b09a743922decaa90`.

### H02 native wrong-receiver sink, bounded to supplied same-package data

After repairing SELECT and supplying an explicit receiver-owned byte array, the Descriptor-free H02 fixture returned:

```text
Wrong B receiver, A private field       8040000003 -> 030000 9000
Wrong B receiver, A identity method     8041000003 -> 001111 9000
Legitimate A private-field control      8042000003 -> 005A5A 9000
Wrong B receiver, A private nativeFill  8043000003 -> 000001 9000
Legitimate nativeFill control           8044000003 -> 000001 9000
```

The applet verified that native fill changed the explicitly passed B array to `0x77`. This proves wrong-object private method/native dispatch and a concrete mutation sink while the private-field guard still rejects the attempted A-secret read. It does **not** show foreign-owner access, cross-context modification, secret disclosure, or privilege escalation: the mutated buffer was supplied by the same caller/package and no native OOB effect occurred. It strengthens the existing H02/type-association concern rather than establishing a new firewall exploit. CAP SHA-256 is `79594a52a1075bbf078e41b6396e7b62ceef7a49adca36462f0d1ac7f6e13f11`; raw log is `artifacts/logs/review-20261207b-native-sio-h02.log`, SHA-256 `9206f5f32129457913a6361b6c0558d7f00e4f67684d1818bc1c86a5d368085a`.

### Reverse H05 and N5 target/fix differential

A global-array repair produced valid positive controls for direct read, native `Util.arrayCopy` read, reference discard marker, and non-null marker: `00005C`, `00015C`, `001235`, and `001236`, all `9000`. With a short-declared/global-reference-actual server, those same reference operations returned identical data, while the typed-short consumer rejected with `030000`. The short-declared/private-reference-actual route rejected with `030000`. This establishes a declared/actual return-kind inconsistency on tested operations, not private-object disclosure: the successful object is explicitly global. Service CAP `fb595760…` and all cases are in `artifacts/logs/review-20261207b-native-sio-h05-global2.log`, SHA-256 `14ea8b18b8c3ca8ad19207073dba9a325e14ce654797e97615c3d2aaec030543`.

The exact N5 ref-declared/short-actual CAP `3a8e064faac376fd114cf840489a134f56adc9d01659f108a8f1cf2d3eec28e6` returns `001234`, `030000`, `030000`, and `001238` for INS55–58 on the sanitized current host. Current normal ARM instead forwards INS56 as `001235` (B5), with Descriptor presence ruled out by repetition. The target-independent return-kind check is at `bc_invoke.cpp:1490-1497`; host work did not establish whether ARM differs in Descriptor lookup, loaded state, or return-kind tagging. This remains an unresolved target/fix differential and failed fixed physical control, not an automatically exploitable reference or native-memory finding.

### Bounded positive native behavior and unit limitations

The native matrix passed valid persistent/transient copies, source==destination, forward/reverse overlap, atomic/non-atomic fill/copy, signed/near-max invalid ranges without destination mutation, `getShort`/`setShort`, negative/near-max APDU receive/send/length rejection, valid receive/send, random/key bounds and reinitialization, and cipher invalid-range preservation plus out-of-place/in-place round trips. Its markers were `7020`, `7030`, `7033/7034`, `7031`, `70320000`, `7050`, and `7060`, each followed by legitimate reuse and final ISD health. These are bounded sink checks, not complete Java Card API or cryptographic conformance.

Sanitized Util compare passed 6/6, sensitive-buffer tests 4/4, and the standalone short-APDU binary emitted only `TEST:PASS` lines with exit 0. `apdu_context_test` and `stack_frame_guards_test` did not run because their current unit targets failed to link against `JC_Instance::nullReferenceFromOwner` (`artifacts/logs/review-20261207b-native-sio-unit-{apdu,stack}-2.log`). The full persistent-transaction test initially aborted with ASan `alloc-dealloc-mismatch` in `std::_Temporary_buffer` under its custom malloc/free injection shim (`...-unit-transaction-2.log`). A separately labeled continuation with only `alloc_dealloc_mismatch=0` reached `TEST:SUMMARY fail=0`; this does not erase or clear the initial allocator mismatch. These unit-harness failures are separated from the clean emulator runtime sanitizer evidence.

**B8 scope:** no new B8 ARM run was performed. Nested ISO and OwnerPIN defects remain host-confirmed pending physical acceptance. No private-object H05 disclosure, cross-owner H02 mutation, native memory corruption, or uncontrolled runtime fault was demonstrated. Exhaustive JCRE privileges, arbitrary crypto state transitions, and private-reference return exploitation were outside the completed bounded matrix.

## B9 — Consolidation and restoration

Final `./tools/fixture-path --verify` again returned `FIXTURES:PASS files=93 jcalgtest=1.8.5 api_caps=48` (`artifacts/logs/review-20261207b-fixtures-final.log`). The decisive B4/B8 logs and CAP/emulator hashes were re-read and recomputed; source snapshots and current HEAD identify `3983a7945e4dc9a0e03683a4ccb62f97dece0767`. No campaign emulator, monitor, or APDU client remains.

F42D's final related cleanup is ISD-only. Its final raw `DF7E` health response and SELECT ISD both returned `9000` (`artifacts/logs/review-20261207b-b9-final-health-F42D.log`). EE11 was independently re-checked as ISD-only with empty instance/package registry responses and healthy raw `DF7E`/SELECT ISD `9000` (`artifacts/logs/review-20261207b-b9-final-state-EE11.log`). Filler package `A00000015100000A` and every generated contract/service/client package were removed. Firmware remained the B0-validated current normal UF2 on F42D and the preserved older comparison image on EE11; no later flash occurred, so no additional cycle gate was required.

The worktree retains the pre-existing modified review/plan files and untracked reports/inbox. No product source, immutable fixture, requirement status, commit, or push was created by this campaign.

### Consolidated security outcome

1. **Strongest demonstrated impact:** archived vulnerable host RTK-01 modifies a service-owned persistent authorization byte used by a protected operation, survives restart and client replacement, and preserves 47 controls. Current fixed host/ARM reject it. The older physical ARM setup divergence and lack of an exact `267569a4` ARM comparison remain explicit.
2. **New host semantic defects:** nested SIO discards ISO exception class/reason at two nesting levels, and OwnerPIN validated state incorrectly rolls back on abort while retry state remains nontransactional. Neither is represented as an authorization bypass or physical result.
3. **Reference/type lifetime:** B9 closes the exercised aborted-reference roots; physical B4 replacement found clean new state and no usable stale-SIO result. B1 did not reach a U store/private-integrity sink, and H02/H05 remain bounded without cross-owner/private disclosure.
4. **Unresolved fixed control:** N5/RETURN_DISCARD still differs between exact current host and normal ARM. It is not silently counted as a fix pass or an exploit.
5. **Recovery blocker:** no controlled physical power-cut mechanism exists, so B3 real flash tearing remains blocked. Host rollback/fault-injection suites and clean disconnects are supplementary only.
6. **No additional promoted defect:** B6 structural/Descriptor and B7 GP/APDU matrices passed their bounded host controls, with the listed conformance and physical-coverage limits retained.

Campaign B is therefore complete as an evidence-gathering campaign, not as a claim that all physical, lifecycle, native, or security properties are proven safe.
