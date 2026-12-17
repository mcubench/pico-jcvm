# Independent assessment of the Mythos52 architecture review

17 December 2026 · Repository snapshot `c17f4f32` · ARM Cortex-M33

**Use the [review](architecture_review_mythos52_20261216.md) to prioritize evidence collection. Defer its proposed firmware changes pending design review.** Its strongest contribution is the distinction between committing an operation, publishing it to the registry and telling a client what happened. Its weakest conclusion is that five small changes would resolve the leading concerns. Two of those changes alter session semantics and recovery policy. Neither has a sufficient success criterion in the report.

I would correct three points before circulating the summary. The security traceability discrepancy is **21 links**, the isolation passes are **candidate-specific user decisions**, and the recorded reset failure includes **cipher state after deselection**. A reader following the proposed USB cleanup alone could miss the last issue entirely.

## Evidence and scope

Mythos52 deliberately read two documents. I checked its claims against those same [functional](FUNCTIONAL_ARCHITECTURE.md) and [security](SECURITY_ARCHITECTURE.md) documents (FA and SA), their [review plan](architecture_review_mythos52_20261216_plan.md), [SPEC](../SPEC.md), [SEC_SPEC](../SEC_SPEC.md), the [requirements ledger](../security/requirements.yaml), selected implementation and test files, and historical [progress records](../progress.md). Both document SHA-256 values match review §2. I distinguish errors reproducible within that scope from additional evidence the reviewer was instructed to omit.

- `git diff --stat 36aa6d5a..f93a9485 -- src choupi tools CMakeLists.txt config` is empty. The two architecture source pins `c4f12bcf` and `f93a9485` differ only in documentation and tracking. This supports comparing mechanisms across those pins. It cannot establish binary identity.
- Between `f93a9485` and the review's `a5346cd5`, [context.cpp](../choupi/src/context.cpp) and [jni.cpp](../choupi/src/jni.cpp) changed how destruction clears a pending deletion request. The review commit itself adds only the report and plan. AR-UA-03 should therefore identify the source revision whenever it discusses lifetime evidence.
- [Release plan §3b](../RELEASE_PLAN.md) and step `20261216-2030-h1-regression-suites` record 102 offline and 27 physical runners passing on the later H1 source (`d8c20d36`, normal `max_crypto` for the physical run). That evidence neither accepts a new candidate nor completes the separate H1–H3 review. AR-UA-05 is right to keep results attached to images.

This assessment includes one rerun of an existing host check, described below. I did not rebuild firmware, run a card campaign, measure stack or flash use, or independently certify the VM. No ledger decision changes here.

## Corrections reproducible from the two documents

| Review claim | Independent result | Significance |
|---|---|---|
| §1.3 and Appendix A | The 53 ratings total 16 S2, 30 S3 and 7 S4. Confidence totals 27 High, 24 Medium and 2 Low. The register has 56 FA and 34 SA entries. | Counts check out. Several findings share a cause, so adding their severities would double-count risk. |
| §1.1 excludes S1 on methodological grounds | Plan §9 provides a separate S1 criterion for documentation that would mislead a safety decision. | Zero S1 may be reasonable. It requires a judgment about reader impact. A firmware demonstration is unnecessary for that criterion. |
| X21 and AR-DG-11 report 12 links in headings only and five in the table only | I count 12 and **nine** respectively. See the reconciliation below. | Fix the index before using it as a coverage checklist. A missing link alone says nothing about whether a control executes. |
| W01 and Appendix C promise eventual installation after commit | FA §9.2 and §16 allow late publication failure and unsuccessful restoration. A journal establishes work to replay. Completion depends on successful replay. | The host can observe an uncertain result even when the durable decision is definite. |
| W07 concludes the marker is absent | A failed marker write does not establish its prior state. The conclusion needs an initially absent marker and a failure before publication. | Separate first personalization from subsequent rotation. AR-DD-11 itself correctly recognizes the extra conditions needed for fallback. |
| AR-ST-10 says incomplete inventories prevent deletion | FA §12 covers a missing inventory. AR-UA-03 correctly distinguishes an undetected omission in a present inventory. | Narrow the strength to detected enumeration failures. Repeating the same enumeration cannot establish completeness. |
| X12 infers profile independence from 449 cases in two builds | Equal counts allow different members. FA §19 also distinguishes internal signatures from supported methods. | Compare the actual sets and the generated support manifests before generalizing across profiles. |

### Recount of SA §9 against §14

I expanded inclusive ranges in the eleven headings B1 through G2, excluding their V evidence keys. For each §14 row I took the subsystem keys before the first comma in the mechanism column, retaining only those eleven keys. This excludes A, H and §11 symmetrically. Each pair consists of one subsystem and one security invariant suffix.

| Set | Count | Pairs grouped by subsystem |
|---|---:|---|
| In both | 45 | 57 heading pairs intersect 54 table pairs |
| Heading only | 12 | B1 015 · C1 019 · C2 020 · D1 003/009 · F1 005/013/015 · F2 014/023 · G1 022 · G2 010 |
| Table only | 9 | B2 020 · C2 014 · D1 014/018 · E 014 · F1 009/023 · G1 016 · G2 017 |

The four missed table entries are **B2 020, D1 018, F1 009 and G1 016**. SA §14 calls its source anchor principal. If the mechanism list is also intentionally selective, say so and document which index is complete. Otherwise maintain one relation and derive both views.

## Where repository evidence changes the priorities

### 1. Session termination and USB ownership

**AR-DG-04 is a real contradiction with a likely documentation fix.** [CMakeLists.txt](../CMakeLists.txt#L438-L450) explicitly disables the SDK background USB task for `pico2_choupi`. The existing local ARM Ninja rules also contain `PICO_STDIO_USB_ENABLE_IRQ_BACKGROUND_TASK=0`. FA §5 has stronger support than SA §§3 and 11 for that worker. This says nothing about every possible interrupt or about a callback nested in cooperative polling. Keep AR-DG-05 separate. AR-DG-06 justifies documenting the composite device and verifying the exact image's enabled functions. A descriptor alone establishes neither the effect of a host request nor a violation of normal build rules.

**AR-DD-04 and AR-IM-03 omit the most useful acceptance criterion.** The [SEC_INV_024 entry](../security/requirements.yaml#L481-L495) cites historical probes 150/152 concerning a cipher retaining use of a deselect-cleared key and a missing event table. That is the basis of the recorded failure. It does not establish current behavior. A manager response queue cleared at power-on addresses a different property.

Document the required effects of deselect, card power events, bus reset, deinit and suspend separately. Include selection, pending replies, LOAD staging, channel authority, validated PIN state, transient data and derived native operation state. For each event verify what is usable on the next command. Preserve the differences between reset and deselect. A shared implementation can follow that contract. A union of clear lists may erase state that should survive. A budget flag alone cannot show when a queued event is observed or what happens to an already committed operation.

### 2. Durable outcomes and cleanup

**Keep AR-DD-01 through 06 as a connected analysis.** Two physical stores can implement one logical decision with replay. The important question is which state remains authoritative while publication is incomplete. The report's six discarded results include an applet callback, a durable marker and startup recovery. Those failures need different responses.

| Observable condition | What the architecture should guarantee |
|---|---|
| Failure before the durable decision | Establish rollback or restrict access to uncertain state. Preserve updates explicitly exempt from rollback. |
| Durable decision, publication pending | Preserve the decision across restart. Repeated recovery must converge on one registry entry and owner. A client must be able to determine the outcome before retrying. |
| Integrity cannot be established | Apply INV-14. Leave flash unchanged and fail closed. Distinguish proven interrupted work from unexplained absence before deleting anything. |
| Cleanup failed after an otherwise usable operation | Identify exactly which later operations depend on that cleanup and what clears the failure. An ATR establishes transport readiness only. |

I would reject AR-DD-05's unconditional post-commit success option until usability is assured. AR-IM-04's proposed restriction on three management commands also leaves applet access unspecified. AR-DD-06 describes an intentional deferred sync contract. Document or type that result before changing every caller. AR-IM-09 is worth evaluating as a grouped update if key and marker form one integrity decision. Keep retry charging independent. Measure the required write cost before adopting AR-IM-08's additional records.

### 3. Isolation and evidence quality

**Keep AR-DG-01 and AR-DG-08. Narrow AR-UA-01 and AR-UA-08.** A reference's kind and owner matter alongside the executing context, object liveness, class and member authorization, delegation and recovery of identity. The report's “only” claim discards those dependencies. Optional metadata limits what can be proved universally. It does not invalidate unconditional admission checks.

[Ledger entries 001 and 002](../security/requirements.yaml#L5-L90) record the user's 15 December pass decisions for `36aa6d5a`, including physical evidence and explicit limits. SA §14 separates the scope of its reconstruction from that decision. Keep both statements. INV-19 remains broader than two peer-access outcomes. Counting parser checks versus frame checks gives no measure of coverage across these boundaries.

For AR-DG-02, [existing receiver and link fixtures](../tests/integration/cap_malformed_vpcd_test.py#L158-L181) already cover parts of the question. Step `20261211-0833-capin05-install-reject-physical` records a ROM field reference refused at INSTALL with no selectable instance and successful cleanup. Cite that historical case alongside the remaining question about general coverage. Likewise AR-DD-07 establishes a maintenance dependency. It presents no observed width disagreement. A shared opcode table could reduce drift while leaving the need for an independent consistency check.

### 4. Quantities that affect design choices

- **AR-DG-07 and AR-TO-02.** [Overlay accounting](../src/pico_filesystem.cpp#L48-L111) identifies the 4,096-byte header sector and 1,024-byte occupancy bitmap. The review's 93,184 bytes at 8,192 entries and crossover at 7,552 are correct. [Journal bounds](../src/pico_filesystem.cpp#L501-L515) run from the sector-rounded end of the snapshot to the slot end. A maximal snapshot can leave zero journal space. The 2,048-byte entry limit is separate. Neither an entry limit nor a slot size measures bytes programmed per update.
- **AR-IM-07 and AR-TO-04.** [The 40-instance bound](../src/cap_store.hpp#L7) is per package. Eight slots give a structural upper bound of 320 pairs before other constraints. A one-record-per-instance design needs a joint byte, entry and owner budget. The proposed estimate of about 40 entries card-wide lacks support. The two unused gaps and legacy region are separated by a filesystem slot. Reclaiming the legacy region leaves two 64 KiB spans, neither large enough for a contiguous 68 KiB slot without moving something.
- **AR-UA-02, AR-UA-07 and AR-IM-05.** The linked stack interval measures reservation. High-water usage and guard effectiveness need separate evidence. [Step 20261215-3100-c12-04-flash-metric](../progress.md#L50632-L50638) reports 256 journal bytes for one failed-LOAD cleanup and 512 for the successful block. A single write sample cannot predict service life. Keep wear and latency as measurements without inventing INV-17 or INV-29.

### 5. Tests and documentation

**AR-DD-14 reproduced.** Running `TMPDIR="$PWD/build" ./tools/test-native-index` against the existing local PC header yielded `TEST:SUMMARY pass=8 fail=1`, exit 1. The bitmap comparison passed for 449 cases. The [APDU assertion](../tools/test-native-index#L55-L61) expects only whitespace before conversion. The generated instance getter clears a receiver-scope flag there. All three inspected getters contain the conversion. A generator marker alone could survive a broken conversion. Keep [SEC-NATIVE-INDEX](../TODO.md#L406) open until a check verifies the actual result handling and detects its removal.

**AR-DG-18 partly resolves immediately.** The overlay suite has separate [append](../tests/unit/rp2350_fs_overlay/rp2350_fs_overlay_test.cpp#L4861) and [group](../tests/unit/rp2350_fs_overlay/rp2350_fs_overlay_test.cpp#L5104) assertions. Both names are correct. Different citation spans can also be legitimate when authors describe different parts of a function.

## Invariant check and disposition

The following judgments concern what the review establishes. They preserve the distinction between an existing gap, an unverified claim and a demonstrated violation.

| Product invariants | Assessment |
|---|---|
| INV-01, INV-02, INV-03, INV-04, INV-05 | ARM and interpreted CAP scope agree. **INV-03 remains an implementation gap** for Java API sequencing identified in FA §13. The full 217-signature inventory includes internal members. Native API behavior is already required. Preserve vetted backends and hardware tests. The build supports main-loop USB ownership. |
| INV-06, INV-07, INV-08, INV-09 | CCID compatibility and the declared API and APDU subset remain the criteria. Check the pinned API contract and manifest before AR-IM-17. Factory gating alone cannot establish reference agreement. |
| INV-10, INV-11, INV-12 | Empty shipment does not decide upgrades. Keep GP interoperability and the replaceable disclosed factory key. A marker failure alone does not demonstrate failed replacement. |
| INV-13, INV-14, INV-15, INV-16 | Session clearing, persistence, reachability and allocation growth require distinct evidence. The report identifies uncertainty about recovery and lifetime. It demonstrates neither a mixed commit nor deletion of a live object. |
| INV-18, INV-19, INV-20, INV-21, INV-22 | Retain known verifier and firewall gaps, best-effort hardening and ordinary key storage. Controlled rejection and a successful next command remain essential. A watchdog reset is insufficient. |
| INV-23, INV-24, INV-25, INV-26, INV-27, INV-28 | Default profile and diagnostic mode are independent. Retain image identity, unchanged fixture pairs and physical normal empty-card acceptance. Reject an 80% slot cap or ninth package as routine tuning. Preserve declared limits. |

| Security invariants | Assessment |
|---|---|
| SEC_INV_001, SEC_INV_002 | Preserve the user decisions for the named candidate and state their limits. |
| SEC_INV_003, SEC_INV_004, SEC_INV_005, SEC_INV_006, SEC_INV_007, SEC_INV_008, SEC_INV_009, SEC_INV_018 | Retain the bridge checks as a strength. Admission, execution, metadata and memory safety each need evidence. The review supplies no global proof. |
| SEC_INV_010, SEC_INV_015, SEC_INV_019, SEC_INV_020, SEC_INV_022 | Charge ordering and grouped replay are meaningful controls. Keep uncertainty about cross-store recovery and physical ordering visible. |
| SEC_INV_011, SEC_INV_012, SEC_INV_013, SEC_INV_016 | Copy count, entropy provenance and key authorization are different questions. Document lifetime through return, deletion and reuse. |
| SEC_INV_014, SEC_INV_017, SEC_INV_021 | Distinguish shared checks from independent ones, availability loss from loss of isolation, and USB configuration from observed routing. |
| **SEC_INV_023, SEC_INV_024** | **Recorded failures.** Both are already user-reviewed as applicable. A disclaimer of demonstrated fault resilience is consistent with a failed requirement. Retain both findings until independently reassessed. |

## Recommended order

1. Correct the index, USB wording and evidence citations. Put the candidate qualifier beside the two pass counts. Repair the existing native-index check under its tracked task.
2. Write the event and durable-outcome tables before modifying handlers. Reconcile the historical deselect evidence with the exact candidate. Keep the existing power-removal decisions in force.
3. Map existing evidence to identity, lifetime and resource claims. Measure remaining stack and storage questions before proposing a guard layout, quota or format migration.
4. Revisit the registry move only if the simpler recovery contract cannot be demonstrated or maintained. Require a migration plan, capacity calculation and measured write costs. Leave release selection and invariant changes with the user.

The review earns its place as a guide to what needs explaining. Its findings become actionable when each names the required behavior, the evidence already available and the observation that would change the decision.
