# Aggregated security review: fix list from Kimi and GLM-5.3 reviews

- **Date:** 2026-12-06
- **Baseline:** commit `797a5998`
- **Inputs:** `docs/review_kimi_20261205.md` (K-xx IDs) and `docs/review_glm53_20261205.md` (F-xx IDs).
- **Scope:** assessment only. Nothing was implemented. Per AGENTS.md, a fix needs a requirement ID and a failing regression test first, and `security/requirements.yaml` status changes belong to the independent reviewer or the user.
- **Checks done here:** five disputed or cheap-to-check claims were re-read against the source (see section 3). No build, test or hardware run.

## 1. Fix list, ordered by priority

Each row is something that can be fixed in firmware, tests, docs or tracker. "Source" shows which review raised it.

### P0: cross-context isolation (release blocker, user-deferred)

| # | Item | Source | Requirements | Suggested direction |
|---|---|---|---|---|
| A1 | Shared-library static fields launder owner. `putstatic_a` stamps the executing package (`bc_static.cpp:345-353`) and read-back maps it to `0xff` "current" (`jc_static.cpp:292-325`), so applet B can read or write applet A's objects. Reproduction recorded in `build/review-regressions/sio-review.log` (4 open cases). Deferred by commit `35e57edf`. | K-01, F6 | SEC_INV_001/002, FW-01/04, SHR-01 | Store the originating context as owner, not the executing package. Add adversarial two-client tests for read, write, arrays, instances, reset/reload and deletion. Alternative: the user records it as a permanent limitation with an applet-facing rule. |

### P1: confirmed defects with a bounded fix

| # | Item | Source | Requirements | Suggested direction |
|---|---|---|---|---|
| B1 | RSA-CRT output is released without verification (`native_rsa_math.hpp:95-194`; used by sign and decrypt). | K-02, F11 | CLIB-04, CRY-19, SEC_INV_023 | Check `result^e mod n == input` before output, or use an infective construction when `e` is absent. Add injected-fault tests for each exponentiation and for recombination. |
| B2 | Declared method return type is not checked against the executed return opcode (`bc_return.cpp:58-213`). | K-08 | BCV-18, SEC_INV_018 | Resolve the declared type once and check every return path. Add mismatch tests. |
| B3 | Load-only libraries never run static-array initialisation. `finishLoad()` does not call `initializeCapStaticArrays()`. | K-06 | CAP-14, SEC_INV_019 | Initialise on the load path with rollback-safe failure. Run the existing `load_only_static_vpcd_test.py`. |
| B4 | The runtime-owned install transaction is visible to the applet: depth is non-zero and the applet cannot begin, commit or abort. | K-07 | INST-02, TX-06, TX-23 | Separate runtime atomicity from the applet-visible transaction state, or define and test a nesting model. |
| B5 | Unconditional `fprintf(stderr,"OBJECT_DELETION:REQUEST…")` in normal builds (`jni.cpp:2153-2162`, only guarded by `CHOUPI_ENABLE_OBJECT_DELETION`, which is ON). | K-12 | MEM-19, INV-24/27 | Gate it under the diagnostics contract or remove it. Check with `tools/test-no-debug-traces` on the exact UF2. |
| B6 | CLA channel and chaining bits are never validated in dispatch (`ccid_apdu_route.hpp:85-118`). `getChannel()` can report N while the applet is on the basic channel. | K-18 | APDU-04/05/07, SEC_INV_021 | Reject non-basic and chaining CLA encodings, or implement the channel semantics the API reports. Use the existing `apdu_cla.hpp` helpers. |
| B7 | PUT KEY failure-restore ignores `fs_erase`/`fs_write` results (`scp03.cpp:630-652`). | K-19 | NVM-01, GP-07 | Check the restore status and fail closed, or rely on an overlay discard if one exists. Add a fault-injected test. |
| B8 | `ShortApduResponseChain::take()` does not bound the `remaining < expected_length` branch by `output_capacity` (`short_apdu.hpp:117-122`). Latent: current callers size their buffers. | K-16 | SEC_INV_009 | Apply `min(remaining, expected_length, output_capacity)` and add a negative unit test. |
| B9 | Aborted-transaction objects are nulled only on the allocating context's stack, a documented shortcut G28 (`context.cpp:537-560`). A reference handed to another context can survive. | K-20 | TX-16/26, SEC_INV_004/005 | Extend the sweep to other contexts' roots, or prove such a reference cannot be stored. Add a cross-context abort test. |
| B10 | No power-up or on-demand known-answer self-tests. | K-21 (F-series: CLIB-01 partial) | CLIB-01, CRY-19 | Add boot-time KATs that disable an algorithm on failure. This costs flash and boot time, so the user should confirm scope first. |

### P2: crypto and entropy assurance

| # | Item | Source | Requirements | Suggested direction |
|---|---|---|---|---|
| C1 | There is no single entropy architecture. Internal consumers (SCP03 challenge, RSA keygen and blinding, ECDSA nonces, ECDH, PQC seeds) use raw `pico_rand`. The health-tested TRNG and CTR_DRBG exist but only in some profiles. The `baseline` profile exposes only raw `get_rand_32`. | K-05, F10 | CLIB-02, CRY-05, PRV-01 | Route sensitive consumers through one assessed interface. Define reseed and failure policy. Rewrite the CLIB-02 evidence text to match the code. |
| C2 | Single DES, 3DES and DES MACs are enabled in the acceptance profile. | F12 | CLIB-12 | Gate by profile or lifecycle policy, or have the user record acceptance. |
| C3 | GCM no-IV mode restarts with a zero IV (`native_cipher.cpp:1094-1146`). This is API-conformant but hazardous. | K-15 | CLIB-10, CRY-17 | Document the applet's nonce responsibility in the applet guide. Add a persistent counter only if the platform claims prevention. |
| C4 | Smaller crypto items: `getPublic()`/`getPrivate()` swap with no defensive assert; PACE-GM uses non-constant-time `mbedtls_ecp_muladd`; OAEP is hard-wired to SHA-1; PKCS#1 v1.5 unpadding timing; no key-pair consistency check after generation. | K-23 | CLIB-03/06/08 | Low priority. Batch as separate small tasks. |

### P3: hygiene and latent items

| # | Item | Source | Requirements | Suggested direction |
|---|---|---|---|---|
| D1 | Dead `cap_store_write` and `cap_store_mark_installed`, bound to slot 63 with a hardcoded AID and no validation (`cap_store.cpp:786-812`). No ARM callers. | K-22, F4 | LOAD-08 | Delete or compile out of the ARM build. Also state that PC `--resume` results are not admission evidence. |
| D2 | Descriptor-less packages skip declared-static-type validation. The comment at `jc_static.cpp:84` claiming execution is rejected without a Descriptor is wrong. | K-25 | BCV-22/14 | Fix the comment. Either require a Descriptor for static access or document the limit. |
| D3 | ROM-package statics skip declared-type checks (`jc_static.cpp:76-78`). Dead today. The `owner_pin_instance` natives do no class check. | K-27 | FW-11, BCV-16 | At LOAD, reject external `StaticFieldref` to non-dynamic packages, mirroring the InstanceFieldref rejection at `cap_load.cpp:950-957`. Add a class check in the OwnerPIN natives. |
| D4 | Reference Location tables are framing-checked only and never consumed. Inert today, but a write primitive if relocation is ever added. | F3 | CAP-13/26 | Record the "no linker" assumption. Validate if relocation is introduced. |
| D5 | Hardcoded import AID aliases and "newer API" allowlists in `jc_import.cpp:54-169`. | F5 | CAP-17/33, BCV-34 | Review whether each alias is still needed. Document the trust list. |
| D6 | `isUnstorableJcreReference` has a fail-open `catch(...)` (`heap.cpp:842-846`). | F9 | FW-28, SEC_INV_015 | Make it fail closed (return true). |
| D7 | Native deselect-access guard coverage depends on re-running the JNI generator. | F8 | FW-10 | Add a CI check that every native taking a transient array has a guard. |
| D8 | `.at()` `std::out_of_range` becomes an uncatchable 6F00 rather than a JCVM exception. Fail-closed, availability only. | Kimi §10.2 | RT-15 | Cosmetic. Convert if cheap. |

### P4: needs a user decision, not just an agent fix

| # | Item | Source | Requirements | Decision needed |
|---|---|---|---|---|
| E1 | No MPU, XN, stack guards or privilege separation on the RP2350 build. | K-03, F13 | HW-02/03/04/06, SEC_INV_014 | Implement independent containment, or formally reduce the claimed attack level. |
| E2 | No signed update, no anti-rollback, no production-state transition. BOOTSEL and CDC 1200-baud reset are open. | K-04, F13 | UPD-01..08, PRV-01/03, HW-09..11 | Already user-declared residual risk (2026-11-28). The residual-risk text must stay in user guidance. |
| E3 | Ten bad SCP03 attempts permanently lock card management and erase the keyset. | K-09, F15 | SRX-03, GP-03, RES-20 | Accepted 2026-11-30. Keep it visible. Document counter wear bounding (SRX-04). |
| E4 | Plaintext keys and PINs in flash. Journal, COW and tombstone residue keeps old key bytes after `clearKeyBytes` or key update, with no secure erase. | K-11, K-26 | MIE-03, NVM-03, CRY-08/12, LIFE-10/11 | Physical-attacker residual risk. A scrub pass or encryption is a design change. Decide whether secure deletion is claimed. |
| E5 | Option B has no published BCV-by-BCV runtime mapping, and Tier T is absent. | K-08, F1, F17 | §6.0, BCV-10..35, CAP-32, MECH-02 | Mapping is a documentation and test deliverable and is agent-doable. Choosing Option B as accepted is the user's decision. |
| E6 | CCID ABORT is a SlotStatus reply without a full class-request plus bulk-abort state machine. No suspend/resume policy and no session inactivity deadline. | K-10 | CCID-04/05/10/12, SEC_INV_024 | The two reviews disagree (see section 2). Settle by test on hardware before choosing a fix. |

### P5: assurance and tracker maintenance

| # | Item | Source | Suggested direction |
|---|---|---|---|
| F1 | Stale `test-stack-frame-guards` evidence. The tracker says red 0/2. GLM says it rebuilt and ran it at 5/5. | F2 | Re-run it. If green, update the CAP-32, RT and SEC_INV rows. |
| F2 | The tracker lags the code: FW-22, INST-02/04, BCV-32, FW-29 and the TRM family (16 of 17 not-assessed) all understate implemented controls. | F2, Kimi §10.3 | Re-run the probes and update the rows with evidence, through the tool. |
| F3 | The CLIB-02 evidence text no longer matches the code. | F10, Kimi §10.3 | Rewrite it. |
| F4 | `docs/security/architecture-security.md` §3.1 says release and undo do not wipe, which is wrong. `arrayCopyNonAtomic` is power-loss atomic here, and the doc does not say so. | K-24 | Correct the doc and state the NVM-02 granularity. |
| F5 | The validation plan still carries a v2.0 baseline label. | Kimi §6 Section 22 | Reconcile it with v3. |
| F6 | Many re-run entries cite `bef9029b`, about 60 commits behind. About half of the applicable rows have empty evidence. | Kimi §10.2 | Refresh evidence against the release image. |
| F7 | Section 25 quantitative gates are not met or measured: fuzz CPU-hours, mutation testing, 10,000 physical tears per class, fault simulation, TVLA and timing, exact-UF2 static analysis. COV and ASY are unassessed. | K-14, K-17, F18 | Run only after P0 and P1 land. A campaign before the K-01 fix would only re-confirm a known blocker. |

## 2. Where the two reviews disagree

| Topic | Kimi | GLM | Assessment |
|---|---|---|---|
| Normal-build diagnostics | K-12: unconditional deletion `fprintf` | MEM-19 met, "no debug strings" | **Kimi is right.** The source confirms it. GLM missed this one line. Fix B5. |
| Logical-channel CLA | K-18: bits never validated, so a gap | FW-21 N/A, APDU-21/22/24 met | **Kimi is right on the facts.** GLM treated channels as out of scope and did not check dispatch. Fix B6. |
| CCID ABORT | K-10: incomplete state machine | CCID-05 "partial-met" | Not settled by reading. Tests on hardware needed (E6). |
| RNG | K-05: baseline uses raw `get_rand_32`, and the better paths are profile-gated | `pico_rand` is TRNG-backed, so not a software PRNG, but no DRBG or health tests | Compatible. Both agree on the gap and the fix (C1). Kimi adds the profile detail. |
| Stack-frame guard test | Not mentioned | Rebuilt and run, 5/5 green, so the tracker is stale | Unverified here. Re-run it (F1). |
| `SEC_INV_024` | Fail | Met | Differs on whether ABORT and suspend count. It depends on the E6 outcome. |
| Invariant totals | 0 pass, 4 fail | 4 fail (001, 002, 014, 023) | Both name 001/002/023 as failures. They differ on 014 (Kimi: not-assessed) and 024 (Kimi: fail, GLM: met). |

## 3. Claims I re-checked against source

| Claim | Result |
|---|---|
| K-12: `OBJECT_DELETION:REQUEST` printed to stderr in the normal path | Confirmed at `jni.cpp:2153-2158`. |
| K-16: undersized-output branch in `short_apdu.hpp` | Confirmed at lines 117-122. |
| K-19: unchecked restore in PUT KEY failure path | Confirmed at `scp03.cpp:630-652`. |
| K-18: routing ignores channel bits, and `cla_channel` and `is_chaining_cla` are used only at `jni.cpp:1534-1538` | Confirmed. |
| `tools/test-stack-frame-guards` exists | Yes. I did not run it. |

The other items (K-01, K-02, and the rest) are taken from the two reports. Both cite the same lines for K-01 and K-02.

## 4. Recommended order

1. **A1.** Decide whether to fix it or record it as a permanent limitation. Everything else is secondary to this.
2. **B1, B2, B5, B6, B7, B8.** Small, well-bounded fixes. Each needs a failing regression first.
3. **B3, B4, B9.** Behaviour and semantics changes. Design them with the install and transaction tests.
4. **C1, C2, B10.** Crypto and entropy work. The user should decide scope for B10 and C2.
5. **D-series and F-series.** Hygiene, tracker and doc corrections. F1 and F2 are cheap and restore trust in the evidence system.
6. **E-series.** User decisions.
7. **F7.** Quantitative campaigns on the exact normal UF2 after the above.

## 5. Not covered

- Neither source review ran a build, test or hardware campaign, and this aggregation did not either.
- Findings not in the reviews were not searched for.
- I did not confirm that the deferred K-01 reproduction still fails at HEAD.
