# SIO host/ARM return-kind differential — 2026-12-08

## Outcome

The Campaign B N5/H05 differential is explained and the exercised native defects are fixed. There is no demonstrated ARM-only return-kind branch. The original comparison did not load the same optional Descriptor components on host and ARM: the host retained the contract library Descriptor, while the ARM replay retained Descriptors only for the service and client. On ARM, interface signature lookup therefore returned `DescriptorUnavailable` and skipped the declared/actual SIO return check.

Two independent native defects also weakened the uploaded-method return check: Descriptor method offsets were translated incorrectly, and the accepted Descriptor type-offset base was guessed per method instead of being retained after whole-component validation. Both are now corrected in native C++. A real malformed CAP regression failed before the fix and passes afterward.

With the same archived CAP bytes and all three Descriptors actually preserved, host and physical ARM now reject both tested return-kind mismatch directions, including return-then-discard. Valid primitive/reference controls, a valid null-reference control, global references, health checks, and next-valid operations continue to work. Descriptor-free operation retains the existing actual-kind fallback on both transports.

This is bounded implementation evidence for BCV-18, SHR-11 and SEC_INV_018, not an independent requirement approval. `security/requirements.yaml` was not changed: SEC_INV_018 remains `partial`, and SHR-11 remains `not-assessed`.

## 1. Baseline and first divergent state

Campaign B reported the ref-declared/short-actual service case as:

```text
fixed host: INS56 RETURN_DISCARD -> 030000 9000
ARM:        INS56 RETURN_DISCARD -> 001235 9000
```

`030000` is the client applet's caught-`SecurityException` result, not an ISO status word. `001235` is the malformed short value returned through a call site whose caller discards the result. The original record is in `docs/review_rt_kimi_20261207_2.md:168-180` and `artifacts/logs/review-20261207b-b5-n5-{load,oracles}-F42D.log`.

The first divergent state is **before marshalling or caller consumption**:

1. The original host harness included Descriptor components for contract, service and client.
2. The original ARM Descriptor-preserving sequence used ordinary GP for the zero-applet contract library and the Descriptor loader only for service/client. Ordinary GP omitted the contract Descriptor.
3. In `bc_invoke.cpp`, `getShareableMethodSignature()` consequently returned `DescriptorUnavailable` on ARM rather than `Found` with a reference return.
4. The N4 condition requires `ShareableSignatureStatus::Found`; it did not call `sioReturnMatchesDeclared()` on ARM.
5. The actual `Stack::ReturnKind::Short` value was therefore marshalled. Because the caller discarded the result, no subsequent typed operation exposed the mismatch, and INS56 returned `001235`.

Thus Descriptor presence **did** explain the original differential; the earlier conclusion that it did not resulted from comparing host all-Descriptor input with ARM service/client-only Descriptor input.

## 2. Declared-to-actual return trace

For a same-transport execution of an uploaded method, the fixed path is:

1. `bc_return.cpp` locates the active method header from the frame entry PC.
2. It converts that address to the CAP Method component's one-based offset, including the exception-handler table.
3. It finds the matching Descriptor method record and decodes the last signature nibble using the Descriptor-wide type-offset base selected during admission.
4. `areturn`, `sreturn`, `ireturn` and `return` require a known declaration to agree with `Reference`, `Short`, `Int` or `Void`. A mismatch throws `SecurityException` before popping the frame.
5. A valid return records its actual `Stack::ReturnKind`, unwinds the frame and publishes the root result when appropriate.
6. For SIO, `bc_invoke.cpp` resolves the interface method declaration. When it is found, `sioReturnMatchesDeclared()` compares that declaration with the server's actual root return kind before marshalling.
7. Marshalling pushes no operand for `Void`, numeric payloads for `Short`/`Int`, and an owner-tagged value for `Reference`. Null remains a legitimate reference. The previous context is then restored.
8. Typed caller operations still enforce their operand kinds. Return-then-discard has no later typed operation, which is why the earlier interface-declaration check is decisive for INS56.

A correct reference kind does not make every object legal across contexts: private and APDU-buffer references remain denied, while valid global-array references can cross under the existing rules. Descriptor-free and unlisted/ambiguous declarations conservatively use the existing actual-kind and typed-consumption behavior rather than inventing a declaration.

## 3. Native defects and minimal fix

### Method offset translation

`declaredReturn()` formerly computed the method offset as `header - methods.data()`. CAP Descriptor method offsets instead include the exception-handler table and start at one. The fixed expression is:

```cpp
1 + method_component->handler_count * sizeof(jc_cap_exception_handler_info)
    + (header - methods.data())
```

Without this translation, lookup normally missed the method and returned `Unknown`, bypassing the uploaded-method declaration check.

### Descriptor type-offset base

The loader accepts the two historical Java Card Descriptor type-offset bases: one relative to `type_descriptor_info`, and one relative to `constant_pool_types`. Both can occasionally decode as structurally valid but different signatures, so accepting a sole non-`Unknown` per-method decoding is unsafe.

`validate_component_payload()` now validates both bases once for the whole Descriptor and stores the unique valid result in `JC_Cap`. Value 0 selects the type-info base, value 2 the constant-pool base, and `0xff` means ambiguous/unavailable. Existing admission behavior for a both-valid Descriptor is retained. In the ambiguous state, return lookup evaluates both bases and enforces the result when they agree; disagreement returns `Unknown` rather than guessing. Assignment operations preserve the metadata byte, and the default member state is ambiguous.

### Regression and harness changes

- The local return fixture now has an unmutated valid null-reference method. Its caller discards the result, and a `reference-short` mutation changes that method to return short.
- `tools/test-return-type-vpcd` asserts the exact APDU outcome for this direct, non-SIO mismatch and the valid null control.
- `run-h05.py` now asserts all 45 operation responses instead of merely printing raw traffic. It adds the valid-global service, `--descriptor 0|1`, `--fixture-dir`, and an exact-reader PC/SC transport using the same response matrix.
- `LoadCapWithDescriptor` accepts a zero-applet library, LOADs it without trying to INSTALL an applet, and still rejects multiple applets. This is a test-loader correction, not a firmware algorithm or Java provider implementation.
- `bc_invoke.cpp` and the existing `sioReturnMatchesDeclared()` mapping needed no change.

No Java firmware, provider/adapter, upstream pinned CAP, or pinned upstream client bytes were added or changed.

## 4. Regression-before-fix evidence

The focused direct regression was added before the runtime correction. On the vulnerable implementation:

```text
artifacts/logs/sio-return-kind-direct-red-20261208T2040Z.log
TEST:SUMMARY pass=6 fail=1
TEST:FAIL patch=reference-short descriptor=1 selected=1
```

The malformed ref-declared/short-actual method incorrectly reached the valid null control's `6A02` path. The decisive inner run is `artifacts/logs/return-type-vpcd-reference-short-d1-20261208T205003Z.log`.

After the final native fix:

```text
artifacts/logs/sio-return-kind-direct-green-20261208T2115Z.log
TEST:SUMMARY pass=7 fail=0
TEST:PASS patch=reference-short descriptor=1 selected=1
```

The malformed return now produces `6F00` through the uncaught `SecurityException`, while the unmutated null-reference method still reaches `6A02`. Existing select/non-select, Descriptor-free, and short-return controls also pass. The direct malformed physical case was not separately replayed; the physical H05 matrix below exercises the same native return validation through real cross-context calls.

A read-only independent review then identified an ambiguous-base regression in the first fix: setting both-valid Descriptors to `Unknown` could discard an agreed declaration. A second focused fixture makes both accepted bases valid and agree on short while the discarded method executes `areturn`. It consistently updates the Descriptor and its Directory size entry. Before the follow-up fix:

```text
artifacts/logs/sio-return-kind-ambiguous-discard-red-20261209T0010Z.log
TEST:SUMMARY pass=8 fail=1
```

The malformed method again reached `6A02`, proving that the check was bypassed without a later typed consumer. After evaluating both bases and retaining their agreed result:

```text
artifacts/logs/sio-return-kind-all-green-20261209T0015Z.log
TEST:SUMMARY pass=9 fail=0
```

The agreed-ambiguous malformed return now gives exact `6F00`; the valid ambiguous control keeps its `6A01` result. Rejection cases now require that exact `6F00`, rather than accepting any response other than the valid-control status. An earlier ambiguous typed-consumer run was rejected later in the caller and is deliberately not counted as a red return-check result.

## 5. Exact fixture identities

The archived CAPs under `build/review-20261207b-native-sio/h05/cap` were not regenerated or replaced:

| Fixture | SHA-256 |
|---|---|
| contract library | `fc0e0fa2d8532a301812d6ad7593ffa8a6d701ca4016521c9e28df22245c4812` |
| normal service | `1491fc8acb587dfcafe2faef11167bf623d2cfc921c12f119ea6e6eb051c9a80` |
| valid-global service | `dedce3c241558811a3e60d7ebc849786e56617cc0bc20975bf0aac49bcf10cda` |
| short-declared/private-reference service | `7d1c6a086bbd3916dffc72563265ffb503719757e18dd789f72f9e96bb960ba0` |
| short-declared/global-reference service | `fb5957608bdf9385300062033c7ee7e91d257c166377db626fb51d5ed15ba9b9` |
| ref-declared/short-actual service | `3a8e064faac376fd114cf840489a134f56adc9d01659f108a8f1cf2d3eec28e6` |
| client | `d9e900195c7a0849b7df5669aac6013384991d3263637850d3dff13bf6ce123d` |

Freshly generated CAP ZIPs had different hashes and were excluded from Campaign B identity comparison. `./tools/fixture-path --verify` also passed independently:

```text
FIXTURES:PASS files=93 jcalgtest=1.8.5 api_caps=48
```

## 6. Host evidence

### Matched-source host/ARM comparison

The host emulator used for the primary matched-source comparison had SHA-256 `325c8841a41a30209660b7d657064fcae8ba94a1b56a995bec0c6311c9621e18`; its ROM mask was `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`. It contained the same SIO changes later built into the physical ARM UF2 below.

```text
artifacts/logs/sio-return-kind-host-d1-20261208T2150Z.log
H05:PASS ... descriptor=1 cases=5 response_checks=45

artifacts/logs/sio-return-kind-host-d0-20261208T2200Z.log
H05:PASS ... descriptor=0 cases=5 response_checks=45
```

After independent review and the follow-up fix, both matrices were rerun at HEAD `293c086a15e2aa28f26ccac9f2cababc70db06d0` plus the reviewed task changes. The final host emulator was `85057d2748e34914287ce433485f98604917360f231483cbcb177d3791b4b0db`:

```text
artifacts/logs/sio-return-kind-host-reviewed-d1-20261209T0017Z.log
H05:PASS label=reviewed-final-d1 descriptor=1 cases=5 response_checks=45 transport=vpcd
artifacts/logs/sio-return-kind-host-reviewed-d0-20261209T0018Z.log
H05:PASS label=reviewed-final-d0 descriptor=0 cases=5 response_checks=45 transport=vpcd
```

Host health SELECT now must return `9000`; it is not merely printed. These logs are host/VPCD results only and are not physical-token evidence.

## 7. Physical ARM build, identity and bring-up

Final source base: `293c086a15e2aa28f26ccac9f2cababc70db06d0` plus the reviewed uncommitted SIO fix described above. The earlier pre-review UF2 `9aad3a68…e28881` passed its cycle and both matrices, but was rebuilt and is not the final acceptance image.

| Item | Value |
|---|---|
| architecture | ARM Cortex-M33, `rp2350-arm-s` |
| profile / mode | `max_crypto` / normal |
| telemetry / profiling / test hooks | OFF / OFF / OFF |
| object deletion | ON |
| normal UF2 | `build/arm/pico2_choupi.uf2` |
| normal UF2 SHA-256 | `69e389b1ad71ccd4e02b2f979d3cb884aac266fb6c2668bb47d548d7099b3243` |
| empty-card UF2 | `artifacts/firmware/pico-jcvm-max_crypto-arm-pico2-empty-card-sio-return-kind-reviewed-ee11-20261209.uf2` |
| empty-card UF2 SHA-256 | `ebfcfe9766200a84b1eac0000f33e61b081ab611c2af0a3ca2d9b4fea00e089d` |
| chip ID | `EE116F37C7E4A04E` |
| exact reader | `Pico 2 CHOUPI CCID [JCVM CCID] (EE116F37C7E4A04E) 00 00` |
| CPLC personalizer | `293C086A` |

Build log: `artifacts/logs/sio-return-kind-arm-build-reviewed-20261209T0020Z.log`. The normal UF2 and packaged empty storage passed:

```text
artifacts/logs/sio-return-kind-no-debug-reviewed-20261209T0045Z.log
NO_DEBUG_TRACES:PASS architecture=arm sha256=69e389b1ad71ccd4e02b2f979d3cb884aac266fb6c2668bb47d548d7099b3243
```

That no-debug output was emitted by the combined packaging/flash command; the same command also records the full normal and empty-card hashes. The full reviewed-image cycle on EE11 passed: `CYCLE:PASS target=choupi firmware=jcvm profile=max_crypto mode=normal`, with 18 `TEST:PASS choupi_runtime` observations and `TEST:SUMMARY pass=1 fail=0` each time. No `TEST:FAIL` or `FAULT` was reported. See `artifacts/logs/sio-return-kind-cycle-reviewed-EE11-20261209T0024Z.log`.

The acceptance UF2 was then packaged from that exact normal UF2 and flashed successfully (`artifacts/logs/sio-return-kind-empty-flash-reviewed-EE11-20261209T0027Z.log`). Reader inventory is in `artifacts/logs/sio-return-kind-readers-reviewed-EE11-20261209T0029Z.log`.

## 8. Physical controlled outcome

The runner loaded the exact archived CAPs, executed INS50–INS58 for five services, asserted every full response, checked ISD SELECT/DF7E/9F7F health, and deleted all fixture instances/packages after each case. Descriptor-present mode used the library-aware Descriptor loader for contract, service and client. Descriptor-free mode used ordinary GP LOAD/INSTALL for all three.

```text
artifacts/logs/sio-return-kind-arm-reviewed-d1-EE11-20261209T0030Z.log
H05:PASS label=reviewed-EE11-d1 descriptor=1 cases=5 response_checks=45 transport=pcsc

artifacts/logs/sio-return-kind-arm-reviewed-d0-EE11-20261209T0034Z.log
H05:PASS label=reviewed-EE11-d0 descriptor=0 cases=5 response_checks=45 transport=pcsc
```

Physical log SHA-256 values are respectively `302b6f4d3f93dcdd1fac6319db50e9a167b1167abc08b40a145b73054ecdbbd3` and `5c133bbf59a61d0c50fcc911f1963e50a85f650c2123388e6c3a90c395c6b7b7`. An independent byte-for-byte log comparison of the APDU response fields found all 90 host/ARM operation responses equal (`artifacts/logs/sio-return-kind-host-arm-reviewed-diff-20261209T0038Z.log`).

Key decisive outcomes, identical to host for the same Descriptor mode:

| Case / operation | Descriptor present | Descriptor free |
|---|---|---|
| ref-declared/short-actual, INS56 discard | `0300009000` reject | `0012359000` actual-kind fallback |
| short-declared/private-reference cases | `0300009000` reject | `0300009000` deny |
| short-declared/global-reference, INS50/51 typed reads | `0300009000` reject | `00005C9000` / `00015C9000` |
| short-declared/global-reference, INS58 discard | `0300009000` reject | `0012389000` actual-kind fallback |
| valid-global, INS52/53 native reads | `00005C9000` / `00015C9000` | same |
| valid-global, INS56/57 valid references | `0012359000` / `0012369000` | same |
| valid normal/next short, INS55/58 | `0012349000` / `0012389000` | same |

All other responses in each 45-response matrix also matched host. Every APDU completed with transport status `9000`; `030000` is the applet-visible rejection marker. All health and GP DATA checks returned `9000`, and GP DATA contained `293C086A`. No cleanup failure was reported; the final GP status is ISD-only (`artifacts/logs/sio-return-kind-final-gp-list-reviewed-EE11-20261209T0038Z.log`). Cleanup now attempts every delete even after a failure and preserves the primary test exception.

## 9. Related regressions

- `./tools/test-return-type-vpcd`: final `TEST:SUMMARY pass=9 fail=0`, including exact direct and agreed-ambiguous rejection cases.
- `./tools/test-rmi-registry`: passed all listed RMI, root/lifetime, typed-pop, unwind and bounds checks; log `artifacts/logs/sio-return-kind-rmi-fixed-20261208T2218Z.log`. It also passed in the final security-unit run.
- `./tools/test-sio-cross-aid-vpcd`: `TEST:SUMMARY pass=35 fail=0`, including valid primitive/int/reference behavior, null/opaque references, interface method resolution, exceptions, caller restoration and deletion/reinstall controls; log `artifacts/logs/sio-return-kind-sio-suite-20261208T2220Z.log`.
- `./tools/test-security-unit` initially reported `TEST:SUMMARY pass=44 fail=0` (`artifacts/logs/sio-return-kind-security-unit-20261208T2245Z.log`). After the review follow-up, 43 passed and `short-apdu` failed to link in `apdu_context_test` because concurrently modified `choupi/src/heap.cpp` requires `choupi_recoverable_allocation_enter/exit` without a test stub (`artifacts/logs/sio-return-kind-security-unit-reviewed-20261209T0038Z.log`). An isolated retry reproduced the same failure (`artifacts/logs/sio-return-kind-short-apdu-retry-20261209T0040Z.log`). The concurrent heap edit is outside this task and was left untouched; this is not a claimed 44/44 final result.
- Exact host H05 matrices: final 45/45 asserted responses in each Descriptor mode, with health checks.
- Exact physical H05 matrices: final 45/45 asserted responses in each Descriptor mode; 90/90 direct host/ARM comparisons equal.

These do not claim exhaustive Java Card verifier or confused-deputy coverage.

## 10. Excluded and corrected runs

- **F42D invalid comparison:** `artifacts/logs/sio-return-kind-arm-baseline-d1-F42D-20261208T2205Z.log` is excluded. The loader initially threw on the zero-applet contract, then service/client loaded without the intended controlled setup. GP DATA identified concurrent firmware `BB7ECBC2`, not the expected baseline `F795D59E`; another session had replaced the image. It is neither passing baseline nor fixed acceptance evidence.
- **Empty log:** `artifacts/logs/sio-return-kind-direct-green-20261208T2055Z.log` is empty and proves nothing. A later direct rerun supplied the cited green evidence.
- **Concurrent HEAD identity check:** `artifacts/logs/sio-return-kind-identity-EE11-20261208T2205Z.log` contains the correct raw `BB7ECBC2` GP DATA response but the generic wrapper exited nonzero because it expected new HEAD `293C086A`. Physical replay assertions use the fixed-image identity recorded above, not this wrapper's concurrent-HEAD expectation.
- An initial no-debug invocation used the wrong CLI form and only produced a usage-path error; the successful correctly formed gate is the cited 2230Z log.
- Original ARM shell reconstruction is not represented as an archived command. The new PC/SC path is now rerunnable through `run-h05.py`.

## 11. Scope and residual risk

The demonstrated effect was a return-contract violation on a discard path, not disclosure of a usable private reference, owner mutation, native-memory corruption, or arbitrary native dispatch. The global-reference controls establish legitimate cross-context behavior; private/APDU-buffer denials remain intact.

Descriptor-free malformed methods can still be forwarded with their actual kind when the caller discards the result. This is shared host/ARM fallback behavior, not claimed Descriptor-based rejection. Typed consumers continue to reject mismatches. Genuinely disagreeing-base declarations also use the conservative unknown-declaration path; agreed declarations are enforced. Broader admission-time BCV/SEC_INV_018 work remains open.

No persistence layout or transaction behavior changed, so INV-14 persistence `sync_bytes`/`journal_bytes` measurements are not applicable. No requirement, invariant or applicability status was modified.

## 12. Rerun commands

From the repository root, with the archived fixture directory intact:

```bash
./tools/test-return-type-vpcd
./tools/test-rmi-registry
./tools/test-sio-cross-aid-vpcd

./tools/env python3 tests/redteam/review-20261207-bytecode/run-h05.py \
  --emulator build/choupi-pc/choupi --rom build/choupi-pc/flash \
  --descriptor 1 --fixture-dir build/review-20261207b-native-sio/h05 \
  --label rerun-d1

PICO_JCVM_HOST_USB_ACCESS=1 ./tools/env python3 \
  tests/redteam/review-20261207-bytecode/run-h05.py \
  --reader 'Pico 2 CHOUPI CCID [JCVM CCID] (EE116F37C7E4A04E) 00 00' \
  --descriptor 1 --fixture-dir build/review-20261207b-native-sio/h05 \
  --label rerun-arm-d1
```

Use `--descriptor 0` for the Descriptor-free matrices. Physical commands require the normal hardware preflight, an identified token, no live campaign, and a fresh or fixture-free card. They delete the generated fixture AIDs after each case.

## 13. Independent judgment

A fresh read-only reviewer first found the ambiguous-base defect and three harness weaknesses. After the follow-up, the same reviewer inspected the corrected code and final evidence and reported all four findings resolved with no new scoped defects:

- both bases are evaluated in the ambiguous state and their agreement is enforced;
- direct rejection requires exact `6F00`;
- physical cleanup attempts every delete and preserves the primary exception;
- host health requires `9000`.

The reviewer gave a positive **bounded implementation judgment** for the 9/9 direct host suite, 45/45 responses per Descriptor mode on host and ARM, 90/90 comparisons, cleanup, full normal `max_crypto` cycle, and final UF2 `69e389b1…3243`, and recommended shipping the scoped implementation. The ambiguous case is host-side evidence; ARM covers the SIO matrices and full runtime cycle. The cleanup error-recovery branch was inspected but not failure-injected. The reviewer did not rerun tests or hardware and excluded the unrelated concurrent heap/`short-apdu` failure.

This model-based independent review is not user approval and does not change SEC_INV_018, SHR-11, applicability, or any other requirement status.
