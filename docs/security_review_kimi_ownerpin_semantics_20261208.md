# OwnerPIN state semantics: B13 / TX-22 / SEC_INV_022 review

**Date:** 2026-12-08

**Step-Id:** `20261208-2131-ownerpin-native-session`

**Implementation and attack execution:** Kimi

**Independent source review:** separate review agent (no edits and no execution)

**Formal disposition:** unchanged; TX-22, TX-25 and SEC_INV_022 status remains for the independent reviewer or user.

## Scope and requirements

This work completes the in-flight REV6-B13 change and separately investigates the capacity-eviction and transaction-rollback defects. It checks TX-22 retry/monotonic-state rollback resistance, TX-25 nontransactional presentation state and SEC_INV_022 durable charging before an observable comparison result. The durable decrement/native comparison path was not rewritten. No Java provider, CAP algorithm implementation, pinned upstream CAP or pinned external client was changed.

The reviewed implementation replaces c81d571d's global `std::vector<fs::Tag>` with the existing per-`JC_Instance` native-session byte at the OwnerPIN flag index. This applies equally to persistent and not-yet-promoted objects. Native-session fields are RAM-only, outside volatile transaction undo, tied to object identity and cleared by the existing heap `CLEAR_ON_RESET` path. Process-wide invalidation on applet/package DELETE was removed; object destruction reclaims the state. Unrelated concurrent working-tree edits were preserved.

## Observed baselines before this follow-up fix

### Existing baseline

The unchanged pre-follow-up runtime passed cases 102–106 and 185, including the original nine-PIN oracle. `c81d571d` independently recorded the old eight-entry failure as expected `09 01`, observed `08 00`. Existing controls therefore established that the eviction defect had been addressed, but did not close the lifecycle review.

### New failing rollback regression

New case 186 creates a local, not-yet-promoted `OwnerPIN` and checks success, failed charging, blocking, `reset()` and `resetAndUnblock()` around both commit and abort. On the tag-vector implementation it returned:

```text
actual   01 03 01 03 01 02 01 00 00 00 00 03 00 03 01
expected 01 03 01 03 01 02 00 00 00 00 00 03 00 03 00
```

Two state reversals were reproduced:

- after a failed check followed by abort, `isValidated()` became true again;
- after `reset()` followed by abort, validation returned.

The durable try count did **not** roll back. This was a TX-25 validation-state defect and could restore authorization after a failed check, not merely cause conservative reauthentication. The existing persistent-field case 102 could not expose it: the defect was in the ordinary-field branch for nonpersistent `JC_Instance` objects, while persistent PINs used the tag table.

Evidence: `artifacts/logs/ownerpin-new-regressions-prefix.log` (SHA-256 `5db5224404cc47b2cdb53fdb3ab4cbcddc795c115bd30d220e5e274eebd10a38`).

### Other baseline distinctions

- More than eight PINs: reproduced by the earlier committed regression, no longer reproduced with the tag vector or the native-session implementation.
- Same-session replacement after deletion: an initial host attempt returned `E6` (`SystemException.ILLEGAL_USE`) because the PC test policy had deletion disabled. With `PICO_JCVM_TEST_OBJECT_DELETION=1`, deletion/replacement controls passed. This did not reproduce a wrong-PIN validation defect.
- Allocation failure: the tag-vector code had a recoverable allocation scope but no focused regression. The new injection test exercises the replacement native-session allocation directly.
- Process-wide deletion clearing: source review showed that deleting an applet invalidated all tags as a defensive measure against reuse. Per-object state removes the need for that overbroad invalidation.

## Fix and focused regressions

`choupi/src/native_owner_pin.cpp` now reads and writes `get/setNativeSessionField_Byte(kValidatedFlag)`. Clearing an already-clear flag performs no allocation. A transition allocation failure is caught inside `RecoverableAllocationScope`, maps to `SystemException.NO_RESOURCE`, and leaves the PIN unvalidated. The global tag vector, tag comparison and obsolete `native_owner_pin.hpp` are deleted. Reset uses the existing selected/inactive-context heap cleanup; no reset path was added speculatively.

The existing `JCTransactionProbe` and native entry points supply these controls:

| Case | Positive controls and expected data |
|---|---|
| 102/104 | Existing persistent classic/predecrement presentation and administrative transaction behavior |
| 103/106 | Reset/restart clears validation but retains the retry counter |
| 185 | Nine independently validated persistent PINs, alternating commit and abort: `09 01` |
| 186 | Local-PIN success, failure, blocking, reset and resetAndUnblock across commit/abort: `01 03 01 03 01 02 00 00 00 00 00 03 00 03 00` |
| 187 | Allocation success/recovery: `00 01 03 01`; injected failure: `E5 00 02 00` |
| 188–190 | Delete one validated PIN while another stays validated; replacement starts unvalidated, including a later serialized read: `01`, `00 01`, `00 01` |
| restore 190 | New process reset clears both the replacement and surviving PIN: `00 00` |

The injected correct-check failure is deliberately fail-closed. The ordinary OwnerPIN restores its try limit **after** setting validation, so `E5 00 02 00` means no validation, one correct presentation remains charged, and no comparison-derived success escapes. The immediately following unarmed check succeeds and restores the limit. This does not demonstrate the different exception-ordering edge of `OwnerPINxWithPredecrement`; that remains a test gap, not an observed failure.

The durable implementation order remains: clear validation; reject an already-blocked PIN; durable `fs_commit_tag` decrement; length/native range checks and constant-time comparison. The established flash unit matrix separately passed:

```text
TEST:PASS commit_tag_is_durable_inside_transaction_without_others
TEST:PASS commit_tag_every_power_cut_is_atomic
TEST:PASS commit_tag_readback_mismatch_refuses_transactional_publication
TEST:PASS commit_tag_without_journal_refuses_inside_transaction
TEST:SUMMARY fail=0
```

These checks establish the persistent primitive and its injected-cut behavior, not an end-to-end electrical tear at a chosen instruction.

## Host evidence

- Full existing transaction suite plus new cases: `TEST:SUMMARY pass=175 fail=0` (`artifacts/logs/ownerpin-full-transaction-postfix-2.log`).
- Allocation injection with `CHOUPI_ENABLE_TEST_HOOKS=ON`: injected `E5 00 02 00`, recovery `00 01 03 01`, `TEST:SUMMARY pass=3 fail=0` (`artifacts/logs/ownerpin-allocation-failure-postfix.log`). This is diagnostic fault-injection evidence, not normal-mode acceptance.
- Deletion-enabled host controls: cases 185, 188, 189 and 190 passed (`artifacts/logs/ownerpin-delete-reuse-enabled-postfix.log`).
- Persistence process restart: prepare `8/8`, restore `45/45` including retry `00 02` and reset replacement state `00 00`; `PERSISTENCE:PASS` (`artifacts/logs/ownerpin-vpcd-persistence-postfix.log`, install/restore logs timestamp `20261208T211544Z`).
- RP2350 overlay unit runner: `TEST:SUMMARY fail=0` (`artifacts/logs/ownerpin-rp2350-fs-overlay.log`).
- Immutable fixture verification: `FIXTURES:PASS files=93 jcalgtest=1.8.5 api_caps=48`.
- Requirements tooling: `tools/security-requirements check`, zero errors. No YAML status or applicability field was changed.

There was no persistent-format or flash-write change in this follow-up. `sync_bytes` and `journal_bytes` were therefore not measured. The test-only environment allocation hook is guarded by `PC_VERSION && CHOUPI_ENABLE_TEST_HOOKS` and is absent from the normal ARM image.

## Physical ARM evidence

All physical results below are targeted lifecycle evidence on one identified token, not full empty-card acceptance.

| Identity | Observed value |
|---|---|
| Chip ID | `F42DD9D07D6D2B07` (confirmed by `lsusb` `iSerial`) |
| Reader | `Pico 2 CHOUPI CCID [JCVM CCID] (F42DD9D07D6D2B07) 02 00` |
| Source | working tree based on `bb7ecbc2`, Step-Id above; unrelated concurrent edits preserved |
| Profile/mode | normal `max_crypto`; object deletion enabled; diagnostic switches OFF |
| UF2 SHA-256 | `9aad3a68a4fc8bab73ceff506ade3dc84c3000ff4230e7eb228a322e35e28881` |
| Transaction CAP SHA-256 | `40a5687dee83d8a4407cd8e2e435259f7b54a52c342965b840eac0a4dccb20ad` |
| Load-code SHA-256 | `810c33b4732123718a96ad8481f36c91dba24aeedbad9c472370761c0d34a5b6` |

`./tools/cycle choupi --profile max_crypto --chipid F42DD9D07D6D2B07` passed three times on that same UF2, each with 18 `TEST:PASS choupi_runtime` results and no failure/fault:

- `artifacts/logs/cycle-choupi-20261208T212107Z.log`;
- `artifacts/logs/cycle-choupi-20261208T212637Z.log`;
- `artifacts/logs/cycle-choupi-20261208T214724Z.log` (final-source rebuild, byte-identical UF2).

F42D was ISD-only before installation. The unchanged repository transaction CAP was installed, then cases 102–106 and 185–190 all passed with the exact responses above. A CCID reset between 102 and 103 cleared validation while retaining three tries. A storage-preserving firmware restart after 105 returned `00 02` in case 106, proving the recorded failed retry survived and validation cleared. Separate client sessions/SELECTs also exercised deselect/reselect without resetting the surviving PIN in case 190.

The independent physical-client assertions are in its unchanged-once-integrated `tests/hardware/JCSystemTransactionPhysicalProbe.java`; it checks full data plus status, not only transport success. Per-case logs are `artifacts/logs/ownerpin-F42D-case-*.log`, reset evidence is `artifacts/logs/ownerpin-F42D-ccid-reset.log`, and installation/board identity logs use the `ownerpin-` prefix.

Cleanup deleted applet `A000000062030101`, package `A0000000620301`, and confirmed `ISD: A000000151000000 (OP_READY)` only (`artifacts/logs/ownerpin-gp-final-F42D.log`).

## Independent review and remaining limits

The separate reviewer found **no new correctness defect** in the scoped per-instance revision. It confirmed the native-session namespace is not transaction-journaled, does not create a GC edge, dies with the object, follows the same reset coverage, and leaves durable decrement ordering and normal-build diagnostic gating intact. This review is independent judgment about the patch, not a requirement-status decision.

Do not overstate the evidence:

1. Cases 188–190 prove replacement independence, not actual handle-slot/tag reuse or positive reclamation telemetry. Current persistent identities are monotonically allocated, reset clears native-session state, and deletion-created replacement objects never inherited validation in the exercised paths. A forced complete-tag-reuse fixture was not constructed.
2. Cold process restore covered a replacement and surviving PIN, but no live-PIN native-session loss/rehydration during one card session was forced.
3. Validation was exercised across the tested deselect/reselect path; promotion of an already-validated local PIN into a persistent field has no dedicated cross-APDU oracle.
4. The predecrement allocation-failure ordering and real ARM native-heap exhaustion were not injected. ARM ran only the allocation positive control; PC ran the scoped failure hook.
5. No programmable power-cut rig was available. CCID reset, firmware restart, injected flash failure and the low-level every-cut matrix must not be presented as a physical timed tear during PIN comparison.
6. This was targeted validation on a development-installed transaction fixture. No new empty-card UF2, pinned JCAlgTest campaign, or full acceptance claim was made.

## Defect disposition by observed reproduction

| Defect/risk | Before follow-up | Current native-session implementation |
|---|---|---|
| Eight-entry capacity eviction | Known red `08 00`; fixed earlier by c81d571d | Not reproduced; nine PINs pass on host and ARM |
| Local validated state restored by abort after failure/reset | Reproduced exactly in case 186 | Not reproduced on host or ARM |
| Unbounded/stale global tag entries | Present by construction; no exhaustion campaign | Implementation removed with the vector |
| DELETE invalidates every PIN | Present by source; no dedicated other-applet dynamic campaign | Process-wide clear removed; same-fixture other PIN survives deletion |
| Allocation failure validates wrong PIN / loses durable charge | No focused baseline injection | Not reproduced: fail-closed `E5`, unvalidated, charged, next check recovers |
| Deletion/replacement validates wrong PIN | Not reproduced in completed host control | Not reproduced on host, cold restore or ARM; actual forced tag reuse remains unproven |
| Durable decrement bypass before comparison | No new end-to-end tear demonstration | No bypass observed; native ordering and low-level durability tests pass; real timed physical tear remains unavailable |
