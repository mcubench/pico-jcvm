# Independent review of the last 20 commits — 2026-12-09

## Review result: changes requested

Reviewed the 20 commits in `3dbfe6b8^..2f3a71b8`, including their combined persistence, allocation, cryptographic, CAP-validation, and OwnerPIN behavior. Findings below are **confirmed by source inspection**; lack of runtime reproduction is stated where relevant.

### 1. High — Failed RNG health checks leave secret-generating operations enabled

- **Commit:** `ea8028afb5ea`
- **Locations:** `choupi/src/native_random.cpp:71-77`, `choupi/src/native_random.cpp:284-290`, `choupi/src/native_random.cpp:317-347`; `choupi/src/native_ecdsa_signature.cpp:374-398`; `choupi/src/native_ec_keypair.cpp:397-400`; `choupi/src/native_rsa_math.hpp:137-156`
- **Trigger:** The RNG boot self-test fails, or `CHOUPI_SELFTEST_FAIL_MASK=4` is used, followed by existing `RandomData.nextBytes()`, ECDSA signing, or EC/RSA key generation.
- **Defect:** Only `RandomData.getInstance()` checks `Alg::Rng`. Existing generators and entropy-dependent cryptographic operations continue using the failed entropy source. In particular, repeated or predictable ECDSA nonces can expose private keys.
- **Violated requirements:** **SEC_INV_013**, **SEC_INV_015**, **INV-08**.
- **Correction:** Gate `nextBytes()` and every entropy-dependent operation, preferably through one checked entropy entry point used by all callers. Add forced-RNG-failure tests proving that random generation, signing, and key generation produce no output or secrets.

### 2. High — Outer INSTALL rollback can recreate records created during that INSTALL

- **Commit:** `2d528f4f6daa`
- **Locations:** `choupi/src/jc_handlers/flashmemory.cpp:206-229`, `choupi/src/jc_handlers/flashmemory.cpp:425-445`; trigger path at `src/cap_load.cpp:1509-1546`
- **Trigger:** An outer INSTALL transaction creates a persistent static-array record; an applet transaction modifies and commits it; INSTALL subsequently fails and rolls back.
- **Defect:** The outer snapshot has `existed == false`, while the nested snapshot has `existed == true`. Rollback first erases the new record using the outer snapshot, then recreates it from the nested snapshot and durably syncs that incorrect state. Thus a failed install can leave persistent state behind.
- **Violated requirements:** **INV-14**; install atomicity requirements **INST-02/TX-06/TX-23**.
- **Correction:** Preserve one outermost image and final existence decision per tag. Nested commit must merge its committed snapshots into the enclosing level without losing the outer nonexistence record; preserve the existing non-atomic update semantics.
- **Missing regression:** Case 197 tests successful INSTALL only. Add failed-INSTALL cases with one and repeated committed nested writes, asserting that created persistent records are absent afterward.

### 3. High — Nested commit discards RAM undo needed by the enclosing INSTALL rollback

- **Commit:** `2d528f4f6daa`
- **Locations:** `choupi/src/jc_handlers/flashmemory.cpp:144-160`, `choupi/src/jc_handlers/flashmemory.cpp:758-787`, `choupi/src/jc_handlers/flashmemory.cpp:832-847`, `choupi/src/jc_handlers/flashmemory.cpp:911-921`; consumer at `choupi/src/jc_types/jc_array.cpp:188-220`
- **Trigger:** During `install()`, modify a pre-existing nonpersistent, nontransient RAM array or object inside an applet transaction, commit that level, then fail the enclosing INSTALL.
- **Defect:** Nested commit calls `finish_applet_transaction(true, false)`, which clears **all** `volatile_undo_records` although the outer transaction remains active. The later outer rollback restores persistent records but cannot restore those RAM writes. Successive nested transactions also lose the correct intermediate before-image.
- **Violated requirements:** **INV-14**, **SEC_INV_015**.
- **Correction:** Maintain nested bases for volatile undo records as well as persistent snapshots. Nested abort should restore/pop only its own level; nested commit must retain before-images required by the enclosing transaction.
- **Missing regression:** Cover nested RAM modification/commit followed by enclosing-install rollback, including two successive nested transactions modifying the same object.

### 4. Medium — AES, SHA-256, and EC failures do not disable all dependent execution paths

- **Commit:** `ea8028afb5ea`
- **Locations:** `choupi/src/native_cipher.cpp:594-630`, `choupi/src/native_cipher.cpp:1066-1134`, `choupi/src/native_cipher.cpp:1184-1258`; `choupi/src/native_ec_key_agreement.cpp:300-324`; `choupi/src/native_ecdsa_signature.cpp:163-198`, `choupi/src/native_ecdsa_signature.cpp:366-377`
- **Trigger:** Force or encounter the corresponding boot self-test failure, then use:
  - AES-CFB, XTS, GCM, or CCM;
  - `ALG_EC_PACE_GM`;
  - ECDSA/RSA operations whose digest helpers invoke SHA-256.
- **Defect:** These paths execute the failed primitive without its gate. The EC-PACE branch bypasses `require(Alg::Ec)` entirely, and several signature paths perform SHA-256 before checking only EC/RSA state.
- **Violated requirements:** **SEC_INV_015**, **INV-08**, cryptographic correctness expectations under **INV-04**.
- **Correction:** Put gates at shared public-operation boundaries covering every AES mode, every EC multiplication branch, and every SHA-256 consumer. Retain low-level gates for restored objects.
- **Coverage defect:** `tools/test-selftest-vpcd:20-25` forces only AES and stops at the first expected `6F00`; it cannot detect these bypasses.

### 5. Medium — Disabled algorithms still succeed at their factories

- **Commit:** `ea8028afb5ea`
- **Locations:** `choupi/src/native_cipher.cpp:1274-1287`, `choupi/src/native_message_digest.cpp:233-275`, `choupi/src/native_signature.cpp:1089-1107`, `choupi/src/native_ec_key_agreement.cpp:173-191`
- **Trigger:** After an algorithm is disabled by its boot self-test, call the corresponding `Cipher`, `MessageDigest`, `Signature`, or EC `KeyAgreement` factory.
- **Defect:** Factories still allocate and return an object instead of reporting `CryptoException.NO_SUCH_ALGORITHM`. Failure occurs only if a later operation happens to contain a gate—and findings 1 and 4 show that some operations do not.
- **Violated requirements:** **INV-08**, **SEC_INV_015**.
- **Correction:** Add algorithm-specific checks to the central factory paths, including OneShot creation, while retaining operation gates for restored objects. Tests should inspect exception reason 3 rather than accepting generic `6F00`.

### 6. Medium — Array-handle insertion remains outside recoverable-allocation coverage

- **Commit:** `9701727d7129`; still present after `c3856855b98e`
- **Locations:** `choupi/src/heap.cpp:1020-1038`, `choupi/src/heap.cpp:1070`, `choupi/src/heap.cpp:1110-1112`, `choupi/src/heap.cpp:1141-1165`, `choupi/src/heap.cpp:1194`; allocator behavior at `src/recoverable_allocation.cpp:66-87`
- **Trigger:** Array construction succeeds, but allocation for the immediately following handle-list insertion fails.
- **Defect:** `makeArrayRecoverable()` destroys its recovery scope when it returns. The subsequent `push_back()` therefore allocates outside that scope. On ARM this reaches the panic-on-OOM allocator; on host, `std::bad_alloc` escapes several `Heap::addArray()` paths. `addTransientArrayResult()` catches `bad_alloc`, but cannot catch the firmware panic at zero recovery depth.
- **Violated requirements:** Java Card resource-failure semantics under **INV-07**; the intended **SEC_INV_015/SEC_INV_017** hardening is incomplete.
- **Correction:** Extend a recoverable scope across both construction and handle insertion in every path, translating failure to the appropriate Java Card exception.
- **Coverage defect:** Existing injection fails inside `makeArrayRecoverable()`, so it never reaches this boundary. Add handle-node-specific injection followed by a successful valid APDU.

### 7. Low — Normal ARM firmware emits an unclassified diagnostic line

- **Commit:** `ea8028afb5ea`
- **Location:** `src/choupi_pico2.cpp:363-370`; checker omission at `tools/test-no-debug-traces:16-28`
- **Trigger:** Every normal ARM boot, including when all self-tests pass.
- **Defect:** `CHOUPI:SELFTEST failed_mask=...` is printed unconditionally. Normal builds must omit diagnostic output and contain no debug strings. The no-debug checker does not recognize `CHOUPI:SELFTEST`, so its pass would not detect this addition.
- **Violated requirement:** **INV-24**.
- **Correction:** Remove the normal-build line or guard it with `CHOUPI_ENABLE_TELEMETRY`; retain any required failure reporting separately. Add `SELFTEST` to the denied-marker regression.

### 8. Low — Persistent-format and nested-transaction changes lack mandated write measurements

- **Commits:** `24527857f2c3`, `2d528f4f6daa`
- **Locations:** reference-package record byte at `choupi/src/jc_handlers/flashmemory.cpp:1110-1158`; acknowledgement at `progress.md:43419-43421`
- **Trigger:** Persistent reference-array serialization or install-time nested transactional writes.
- **Defect:** The reference-array fix changes the persistent record format, and the nested-install change alters persistence rollback behavior, but the records explicitly state that `CHOUPI:FS_APDU` `sync_bytes` and `journal_bytes` were not measured. No hardware cycle covered the new nested-install path.
- **Violated requirement:** The persistence-validation directive, and acceptance limitations under **INV-27**.
- **Correction:** Record profiling-build `sync_bytes`/`journal_bytes` for representative writes and nested rollback/commit cases, then collect targeted evidence on a normal identified-token build.

## Unverified concern

- **OwnerPIN may remain validated if restoring its retry limit fails.** In `choupi/javacard-sdk/javacard-api/src/javacard/framework/OwnerPIN.java:229-234` (relevant to `293c086a15e2`), validation is set before `ownerPinSetTries(tryLimit)`. If that durable restore throws and the applet catches the exception, the per-object session flag in `choupi/src/native_owner_pin.cpp:56-84` remains true although `check()` did not return success. No test injects failure at that exact point. Restore the counter before validation or clear validation on failure, then add commit-failure coverage. This is **not dynamically confirmed**, but warrants assessment against **SEC_INV_015/SEC_INV_022**.

## Evidence assessment

- The final per-object OwnerPIN changes otherwise show no new source-confirmed correctness defect; durable decrement still precedes comparison.
- `progress.md:43409` explicitly acknowledges that SHA-256/RSA/EC/RNG hardware behavior after the self-test change was not shown; recorded AES results do not cover findings 1, 4, or 5.
- The cited OwnerPIN logs `ownerpin-full-transaction-postfix-2.log` and `ownerpin-allocation-failure-postfix.log` contain emulator stderr, not the claimed client-side 175/175 and injected-response assertions. Other physical case logs exist, but these particular citations do not independently substantiate those claims.
- Fourteen PC/SC-backed security VPCD runners were skipped in the recorded runner validation, including RTK-03 and scratch-allocation regressions.
- The three large harness/documentation commits `3dbfe6b8`, `0ac53c5f`, and `6fd76d17` have no matching progress records found in `progress.md`.
- No additional confirmed CAP-validator memory-safety defect was found in the reviewed changes beyond the allocation and transaction findings above.

Skipped: new builds/tests, physical hardware, and exhaustive auditing of the roughly 21,000 lines of newly imported red-team fixtures. The confirmed failure paths still need focused red/green reproduction; existing evidence does not establish empty-card acceptance.
