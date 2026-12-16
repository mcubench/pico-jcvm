# Architecture reconstruction record

R = c4f12bcfbfad4ae35f3cec76d8b72823bbc53a39. GPT-6, 20261216-0755-architecture. Use the same R for all slices. P verified the six recursive pins in the plan. Delta from 144aa16b is documentation only. Excluded working edits to RELEASE_NOTES_v0.4.md and untracked Mythos and daily reviews. No matching acceptance build inferred. Resume via the chapter keys below, the plan and the current manuscript. The register follows dependency order.

| Slice | State | Reviewed scope and retained evidence | Remaining uncertainty or next action |
|---|---|---|---|
| P | done | §2, source baseline, authority and ledger | Exact image provenance required for binary claims |
| A | done | §§3–8, target linkage and startup | SDK startup privileges inherited |
| B1 | done | §9 B1 routing, power, transport | Physical ABORT and disconnect equivalence unconfirmed |
| B2 | done | §9 B2 session, key and command states | No production identity assurance |
| C1 | done | §9 C1 framing and identity | No blanket AID disjointness claim |
| C2 | done | §9 C2 linking, publication and restoration | Descriptor-free typing and recovery scope |
| D1 | done | PC, frame, kinds, arithmetic, V4 | Host checks cover selected boundaries |
| D2 | done | Invocation, known return kinds and unwind | Unknown declarations |
| E | done | Owner propagation and SIO paths, V5 | Nested and retained contexts depend on metadata |
| F1 | done | Bridge, receiver, conversion families | Generated binary membership unverified |
| F2 | done | Keys, entropy, family gates, V6 | Physical erasure and entropy assurance unestablished |
| G1 | done | Store, transaction and lifecycle replay, V7 | Multiple faults and physical media |
| G2 | done | PIN, object retention and reuse, V7–8 | Allocation origins and event equivalence |
| H | done | §§10–12 limits, profile and failure semantics | Guarded allocation scope, SEC_INV_023/024 |
| V | done | §§13–14, 14 distinct host wrappers and historical evidence | V10 failed one assertion on both cached headers |
| Z | done | §§1–17, five cross-layer walks and register | See documentary acceptance and Q1–Q6 |

## Execution method and exceptions

The manuscript and register were written incrementally at document granularity. For maintenance, the chapter key plus named symbol identifies a decision. A separate numbered row per predicate would duplicate the prose, so the detailed conditions and failure outcomes live beside their current source citations. See §14 for reverse links. This register lives outside the manuscript to keep execution bookkeeping separate. The work used bounded sequential subject reviews in one assignment. No product edits or release reevaluation.

The primary source baseline follows the plan. The exact normal max_crypto ELF and ROM output for R were unavailable. Comparison of two existing generated headers is labeled separately. The opcode inventory counts source handlers before conditional compilation. The JNI inventory counts cached cases only. These scopes preclude a claim of per-image native coverage. No new firmware build, physical acceptance, VPCD campaign or external scanner. Fresh results are in §13. Step records and durable conclusions are indexed there rather than relying on local logs.

## Follow-up register

| Item | Owner and next evidence | Effect on document |
|---|---|---|
| Q1 | Build maintainer, compare exact normal ELF, manifest, SDK and generated tables | §§2, 9F, 10 conditional |
| Q2 | Test maintainer, review tools/test-native-index:55–61 against the receiver-scope generator and both cached headers | V10 failed. All three global conversions present by inspection. No test edited |
| Q3 | Product owner, RELEASE_PLAN.md C12R2-D1 through D4 | C2 and E, no full verifier, unconditional storage cleanup or exhaustive proxy claim |
| Q4 | Independent reviewer, reconcile SEC_INV_023/024 evidence with event matrix and later CRY-09 evidence | §§10–16 retain both fail statuses |
| Q5 | Storage reviewer, compare allocation origins and multi-store error evidence to G1 | Abort nulling restricted to tracked origins. Electrical behavior outside the cut model |
| Q6 | Release owner, retain candidate-specific history and INV-12 disclosure | No transfer of candidate acceptance, waiver or security verdict |

## Documentary acceptance

- All 16 package keys in the plan are accounted for. The chapter structure covers 17 sections. Five Mermaid blocks depict the system, admission, execution, delegation and recovery. The lifecycle table distinguishes ordinary and exceptional exits. Diagram edges were compared to the chapter paths. Markdown parsing checks the blocks and tables, without a Mermaid renderer.
- The 24 security IDs and assessment statuses match SEC_SPEC.md and the ledger. The 27 product obligations map to A (01–05), B1/C/F (06–09), B2/G (10–12), G/H (13–16), C–G/H (18–22), P/A/H/V (23–27) and C/D/G/H (28). Numbers 17 and 29 remain unused.
- Compared register IDs and YAML line numbers in both directions. All 610 IDs occur once as primary rows. Chapter keys distinguish assignment from implementation or pass. Ledger fields were read only. The architecture matrix is the detailed assessment of the 24 invariants. Other rows retain existing judgments.
- Reviewed the five §12 paths against rejection and lifecycle outcomes. Checked repository links, symbols and cited line bounds, historical commit resolution, Step-Id references, log hashes and Markdown tables. The distinction between reported evidence and fresh tests is preserved.
- Documentation coverage is complete within the stated source baseline. V10 remains failed. Q1–Q6 bound the conclusions. New measurements, changes to tests, deployment and reassessment of formal statuses are outside this review.

## Run index

Local logs under build/architecture-review are optional copies. Reproduction commands, assertions, failed initial runs and limitations are in §13. Overlay is a focused fake-flash unit suite. The stop condition was the wrapper summary or timeout. This exercises the recovery path without operating a device.

| Log | SHA-256 | Exit on recorded run |
|---|---|---|
| cap-bytecode-pc-bounds.log | 8b2c2c76c8166eb4b887553cb014a9c031add7352941e0ee7e749196ad86a907 | 0 |
| cap-constant-pool-validation.log | 93f9da463de80ad4e42d551768685dc07f68f2672fe9fb7683068f54439b4d0c | 0 |
| ccid-apdu-route.log | 022c7e0de00e9a0071e10009bde16c5d98201051792fe39b080613eed472d64f | 0 |
| ccid-rx-framing.log | 1d4607f928c59e433ab03e4477f6846ddda9f69050de5374efacc856a838ea90 | 0 |
| execution-budget.log | 08b89c8b1746f55ff2fcbf8c7eefdbb000d09885b5380a5bf7d71766371d1acf | 0 |
| native-index-pc.log | dcdc73245d43e98515f2dc628d10fdd70bd77687bacd5f7e264cf8280356f5e0 | 1 |
| native-index.log | dcdc73245d43e98515f2dc628d10fdd70bd77687bacd5f7e264cf8280356f5e0 | 1 |
| native-selftest.log | ba3d2e4134105c2cbd02ed3ba23d80ed5394bfd9ff7af7181faeb84f8c68bee6 | 0 |
| opcode.log | 37e67a0e40994f6ebc3abb1d48d987d1bbae3473023dfd22ff593b52e76e2dd5 | 0 |
| overlay.log | 6620999164b159d3b65ee8d5ff1da34bd87e87556f0b0cdca8d29e129e002a0f | 0 |
| persistent-transaction.log | 5920752d4789212f5ecc93631a083b4e6a53506d23976e70340b158481740a22 | 0 |
| scp03-keys.log | 24a1dced6f9e4d5387ee5182b6488f544cc5295987eafb72bf278ebbfa60b1f3 | 0 |
| sensitive-buffer.log | d3dcf4f6fdfadacdb321662f0132f91d7ca3acdbffaf266acf477bfafcfd15bc | 0 |
| short-apdu.log | 408c8561f6228885325b03d1349733ba7790c8421eec91d119d7b870619f199b | 0 |
| stack.log | b12ef9bc3e65d8b57f1e021c17292ab97e0ea6284fd1a24a8b911eac360dc803 | 0 |

## Implementation inventory

Each decoder member below resolves to exactly one Bytecodes definition in the named J/jc_bytecodes file at R. Names omit bc_. This is source membership, including conditional and restricted entries. Consult §9C for admission and §9D–F for reachable decisions.

| File | Primary mechanism | Count | Members |
|---|---|---|---|
| bc_arithmetic.cpp | D1 | 32 | i2b, i2s, iadd, iand, idiv, iinc, iinc_w, imul, ineg, ior, irem, ishl, ishr, isub, iushr, ixor, s2b, s2i, sadd, sand, sdiv, sinc, sinc_w, smul, sneg, sor, srem, sshl, sshr, ssub, sushr, sxor |
| bc_array_access.cpp | E | 11 | newarray, anewarray, arraylength, aaload, aastore, baload, bastore, saload, iaload, sastore, iastore |
| bc_branching.cpp | D1 | 40 | ifeq, ifne, iflt, ifge, ifgt, ifle, ifnull, ifnonnull, if_acmpeq, if_acmpne, if_scmpeq, if_scmpne, if_scmplt, if_scmpge, if_scmpgt, if_scmple, goto, jsr, ret, stableswitch, itableswitch, slookupswitch, ilookupswitch, ifeq_w, ifne_w, iflt_w, ifge_w, ifgt_w, ifle_w, ifnull_w, ifnonnull_w, if_acmpeq_w, if_acmpne_w, if_scmpeq_w, if_scmpne_w, if_scmplt_w, if_scmpge_w, if_scmpgt_w, if_scmple_w, goto_w |
| bc_const.cpp | D1 | 20 | aconst_null, sconst_m1, sconst_0, sconst_1, sconst_2, sconst_3, sconst_4, sconst_5, iconst_m1, iconst_0, iconst_1, iconst_2, iconst_3, iconst_4, iconst_5, bspush, sspush, bipush, sipush, iipush |
| bc_exceptions.cpp | D2 | 1 | athrow |
| bc_invoke.cpp | D2 | 4 | invokevirtual, invokespecial, invokestatic, invokeinterface |
| bc_object.cpp | E | 3 | new, checkcast, instanceof |
| bc_object_field.cpp | E | 24 | getfield_a, getfield_b, getfield_s, getfield_i, putfield_a, putfield_b, putfield_s, putfield_i, getfield_a_w, getfield_b_w, getfield_s_w, getfield_i_w, getfield_a_this, getfield_b_this, getfield_s_this, getfield_i_this, putfield_a_w, putfield_b_w, putfield_s_w, putfield_i_w, putfield_a_this, putfield_b_this, putfield_s_this, putfield_i_this |
| bc_others.cpp | F1 | 3 | nop, impdep1, impdep2 |
| bc_return.cpp | D2 | 4 | areturn, sreturn, ireturn, return |
| bc_stack.cpp | D1 | 7 | pop, pop2, dup, dup2, dup_x, swap_x, icmp |
| bc_stack_load.cpp | D1 | 15 | aload, sload, iload, aload_0, aload_1, aload_2, aload_3, sload_0, sload_1, sload_2, sload_3, iload_0, iload_1, iload_2, iload_3 |
| bc_stack_store.cpp | D1 | 15 | astore, sstore, istore, astore_0, astore_1, astore_2, astore_3, sstore_0, sstore_1, sstore_2, sstore_3, istore_0, istore_1, istore_2, istore_3 |
| bc_static.cpp | E | 8 | getstatic_a, getstatic_b, getstatic_s, getstatic_i, putstatic_a, putstatic_b, putstatic_s, putstatic_i |

The observed V10 header groups 449 cases by package prefix. Java Card security 134, framework 127, runtime bridge 75, javacardx crypto 41, javacardx security 29, javacardx framework 20, java.lang 13, javacardx APDU 6 and one each for secure random bridge, java.io, java.rmi and javacardx external. F1 covers shared conversion and F2 covers selected cryptographic families. This grouping does not establish that every native operation has independent regression evidence.

## Ledger crosswalk

At R there are 571 applicable, 32 not-applicable and 7 residual-risk entries. The table maps each ID to the defining line of requirements.yaml, which also holds the exact text, rationale and recorded evidence. Status and applicability are copied for navigation without changing any decision. The owner is the primary architectural chapter or verification section. Additional keys identify related areas, not proof of satisfaction. V handles test/tool entries. Use §§13–14 for actual verification limits. A not-assessed row stays unverified as a complete property.

| ID | YAML line | Primary and related chapters | Applicability | Reviewed | Ledger status |
|---|---|---|---|---|---|
| SEC_INV_001 | 5 | E | applicable | True | pass |
| SEC_INV_002 | 48 | E | applicable | True | pass |
| SEC_INV_003 | 92 | D2 | applicable | True | partial |
| SEC_INV_004 | 106 | E | applicable | True | partial |
| SEC_INV_005 | 125 | E | applicable | True | partial |
| SEC_INV_006 | 149 | D1 | applicable | True | partial |
| SEC_INV_007 | 162 | D1 | applicable | True | partial |
| SEC_INV_008 | 176 | D1 | applicable | True | not-assessed |
| SEC_INV_009 | 186 | B1 | applicable | True | partial |
| SEC_INV_010 | 202 | G1 | applicable | True | partial |
| SEC_INV_011 | 218 | G2 | applicable | True | partial |
| SEC_INV_012 | 232 | D2 | applicable | True | partial |
| SEC_INV_013 | 254 | F2 | applicable | True | not-assessed |
| SEC_INV_014 | 264 | H | applicable | True | not-assessed |
| SEC_INV_015 | 274 | H | applicable | True | partial |
| SEC_INV_016 | 308 | G2 | applicable | True | partial |
| SEC_INV_017 | 323 | H | applicable | True | not-assessed |
| SEC_INV_018 | 366 | C2 | applicable | True | partial |
| SEC_INV_019 | 385 | G1 | applicable | True | partial |
| SEC_INV_020 | 400 | G1 | applicable | True | partial |
| SEC_INV_021 | 414 | B1 | applicable | True | partial |
| SEC_INV_022 | 429 | G2 | applicable | True | partial |
| SEC_INV_023 | 466 | H | applicable | True | fail |
| SEC_INV_024 | 481 | B1 | applicable | True | fail |
| FW-01 | 497 | E | applicable | True | fail |
| FW-02 | 515 | E | applicable | True | partial |
| FW-03 | 531 | E | applicable | True | partial |
| FW-04 | 545 | E | applicable | True | fail |
| FW-05 | 562 | E | applicable | True | not-assessed |
| FW-06 | 573 | E | applicable | True | not-assessed |
| FW-07 | 584 | E | applicable | True | not-assessed |
| FW-08 | 595 | E | applicable | True | partial |
| FW-09 | 611 | E | applicable | True | not-assessed |
| FW-10 | 623 | E | applicable | True | partial |
| FW-11 | 638 | E | applicable | True | not-assessed |
| FW-12 | 649 | E | applicable | True | not-assessed |
| FW-13 | 660 | E | applicable | True | not-assessed |
| FW-14 | 672 | E | applicable | True | partial |
| FW-15 | 686 | E | applicable | True | not-assessed |
| FW-16 | 698 | E | applicable | True | pass |
| FW-17 | 714 | E | applicable | True | pass |
| FW-18 | 732 | E | applicable | True | not-assessed |
| FW-19 | 744 | E | applicable | True | not-assessed |
| FW-20 | 755 | E | applicable | True | not-assessed |
| FW-21 | 766 | E | not-applicable | True | not-assessed |
| FW-22 | 778 | E | applicable | True | partial |
| FW-23 | 801 | E | applicable | True | not-assessed |
| FW-24 | 812 | E | applicable | True | not-assessed |
| FW-25 | 823 | E | applicable | True | pass |
| FW-26 | 913 | E | not-applicable | True | not-assessed |
| FW-27 | 927 | E | not-applicable | True | not-assessed |
| FW-28 | 940 | E | applicable | True | pass |
| FW-29 | 963 | E | applicable | True | partial |
| SHR-01 | 986 | E | applicable | True | fail |
| SHR-02 | 1004 | E | applicable | True | pass |
| SHR-03 | 1020 | E | applicable | True | partial |
| SHR-04 | 1036 | E | applicable | True | not-assessed |
| SHR-05 | 1048 | E | applicable | True | not-assessed |
| SHR-06 | 1059 | E | applicable | True | not-assessed |
| SHR-07 | 1070 | E | applicable | True | pass |
| SHR-08 | 1091 | E | applicable | True | pass |
| SHR-09 | 1110 | E | applicable | True | pass |
| SHR-10 | 1125 | E | applicable | True | not-assessed |
| SHR-11 | 1138 | E | applicable | True | not-assessed |
| SHR-12 | 1150 | E | applicable | True | not-assessed |
| CAP-01 | 1161 | C1 C2 | applicable | True | partial |
| CAP-02 | 1179 | C1 C2 | applicable | True | pass |
| CAP-03 | 1197 | C1 C2 | applicable | True | pass |
| CAP-04 | 1213 | C1 C2 | applicable | True | pass |
| CAP-05 | 1229 | C1 C2 | applicable | True | partial |
| CAP-06 | 1246 | C1 C2 | applicable | True | partial |
| CAP-07 | 1296 | C1 C2 | applicable | True | pass |
| CAP-08 | 1312 | C1 C2 | applicable | True | partial |
| CAP-09 | 1328 | C1 C2 | applicable | True | partial |
| CAP-10 | 1344 | C1 C2 | applicable | True | partial |
| CAP-11 | 1360 | C1 C2 | applicable | True | partial |
| CAP-12 | 1377 | C1 C2 | applicable | True | partial |
| CAP-13 | 1393 | C1 C2 | applicable | True | partial |
| CAP-14 | 1409 | C1 C2 | applicable | True | partial |
| CAP-15 | 1426 | C1 C2 | applicable | True | partial |
| CAP-16 | 1453 | C1 C2 | applicable | True | pass |
| CAP-17 | 1472 | C1 C2 | applicable | True | partial |
| CAP-18 | 1489 | C1 C2 | applicable | True | partial |
| CAP-19 | 1505 | C1 C2 | applicable | True | partial |
| CAP-20 | 1522 | C1 C2 | applicable | True | not-assessed |
| CAP-21 | 1534 | C1 C2 | applicable | True | partial |
| CAP-22 | 1550 | C1 C2 | applicable | True | partial |
| CAP-23 | 1565 | C1 C2 | applicable | True | pass |
| CAP-24 | 1581 | C1 C2 | applicable | True | partial |
| CAP-25 | 1596 | C1 C2 | applicable | True | partial |
| CAP-26 | 1612 | C1 C2 | applicable | True | partial |
| CAP-27 | 1631 | C1 C2 | applicable | True | pass |
| CAP-28 | 1648 | C1 C2 | applicable | True | pass |
| CAP-29 | 1663 | C1 C2 | not-applicable | True | not-assessed |
| CAP-30 | 1676 | C1 C2 | not-applicable | True | not-assessed |
| CAP-31 | 1689 | C1 C2 | applicable | True | partial |
| CAP-32 | 1707 | C1 C2 | applicable | True | partial |
| CAP-33 | 1726 | C1 C2 | applicable | True | partial |
| LOAD-01 | 1743 | C1 B2 | applicable | True | pass |
| LOAD-02 | 1760 | C1 B2 | applicable | True | partial |
| LOAD-03 | 1775 | C1 B2 | applicable | True | pass |
| LOAD-04 | 1790 | C1 B2 | applicable | True | not-assessed |
| LOAD-05 | 1801 | C1 B2 | applicable | True | partial |
| LOAD-06 | 1817 | C1 B2 | applicable | True | partial |
| LOAD-07 | 1833 | C1 B2 | applicable | True | partial |
| LOAD-08 | 1848 | C1 B2 | applicable | True | partial |
| LOAD-09 | 1863 | C1 B2 | applicable | True | partial |
| LOAD-10 | 1878 | C1 B2 | applicable | True | partial |
| LOAD-11 | 1893 | C1 B2 | applicable | True | partial |
| LOAD-12 | 1909 | C1 B2 | applicable | True | partial |
| LOAD-13 | 1925 | C1 B2 | applicable | True | pass |
| LOAD-14 | 1940 | C1 B2 | applicable | True | not-assessed |
| LOAD-15 | 1951 | C1 B2 | applicable | True | not-assessed |
| LOAD-16 | 1962 | C1 B2 | applicable | True | partial |
| LOAD-17 | 1978 | C1 B2 | applicable | True | not-assessed |
| LOAD-18 | 1989 | C1 B2 | applicable | True | pass |
| INST-01 | 2005 | C2 G1 | applicable | True | partial |
| INST-02 | 2020 | C2 G1 | applicable | True | not-assessed |
| INST-03 | 2045 | C2 G1 | applicable | True | partial |
| INST-04 | 2060 | C2 G1 | applicable | True | not-assessed |
| INST-05 | 2076 | C2 G1 | applicable | True | pass |
| INST-06 | 2095 | C2 G1 | applicable | True | partial |
| INST-07 | 2111 | C2 G1 | applicable | True | not-assessed |
| BCV-01 | 2124 | C2 D1 | applicable | True | pass |
| BCV-02 | 2142 | C2 D1 | applicable | True | pass |
| BCV-03 | 2159 | C2 D1 | applicable | True | pass |
| BCV-04 | 2175 | C2 D1 | applicable | True | partial |
| BCV-05 | 2200 | C2 D1 | applicable | True | pass |
| BCV-06 | 2217 | C2 D1 | applicable | True | pass |
| BCV-07 | 2233 | C2 D1 | applicable | True | pass |
| BCV-08 | 2250 | C2 D1 | applicable | True | pass |
| BCV-09 | 2266 | C2 D1 | applicable | True | pass |
| BCV-10 | 2282 | C2 D1 | applicable | True | not-assessed |
| BCV-11 | 2294 | C2 D1 | applicable | True | partial |
| BCV-12 | 2309 | C2 D1 | applicable | True | not-assessed |
| BCV-13 | 2321 | C2 D1 | applicable | True | not-assessed |
| BCV-14 | 2333 | C2 D1 | applicable | True | not-assessed |
| BCV-15 | 2345 | C2 D1 | applicable | True | not-assessed |
| BCV-16 | 2369 | C2 D1 | applicable | True | not-assessed |
| BCV-17 | 2381 | C2 D1 | applicable | True | not-assessed |
| BCV-18 | 2393 | C2 D1 | applicable | True | not-assessed |
| BCV-19 | 2406 | C2 D1 | applicable | True | not-assessed |
| BCV-20 | 2418 | C2 D1 | applicable | True | not-assessed |
| BCV-21 | 2430 | C2 D1 | applicable | True | not-assessed |
| BCV-22 | 2442 | C2 D1 | applicable | True | not-assessed |
| BCV-23 | 2454 | C2 D1 | applicable | True | not-assessed |
| BCV-24 | 2466 | C2 D1 | applicable | True | not-assessed |
| BCV-25 | 2478 | C2 D1 | applicable | True | partial |
| BCV-26 | 2494 | C2 D1 | applicable | True | not-assessed |
| BCV-27 | 2506 | C2 D1 | applicable | True | not-assessed |
| BCV-28 | 2517 | C2 D1 | applicable | True | pass |
| BCV-29 | 2531 | C2 D1 | applicable | True | partial |
| BCV-30 | 2547 | C2 D1 | applicable | True | pass |
| BCV-31 | 2563 | C2 D1 | applicable | True | pass |
| BCV-32 | 2581 | C2 D1 | applicable | True | not-assessed |
| BCV-33 | 2607 | C2 D1 | applicable | True | not-assessed |
| BCV-34 | 2620 | C2 D1 | applicable | True | partial |
| BCV-35 | 2635 | C2 D1 | applicable | True | not-assessed |
| RT-01 | 2649 | D1 D2 | applicable | True | not-assessed |
| RT-02 | 2660 | D1 D2 | applicable | True | not-assessed |
| RT-03 | 2671 | D1 D2 | applicable | True | not-assessed |
| RT-04 | 2686 | D1 D2 | applicable | True | not-assessed |
| RT-05 | 2701 | D1 D2 | applicable | True | not-assessed |
| RT-06 | 2715 | D1 D2 | applicable | True | partial |
| RT-07 | 2730 | D1 D2 | applicable | True | not-assessed |
| RT-08 | 2741 | D1 D2 | applicable | True | partial |
| RT-09 | 2754 | D1 D2 | applicable | True | partial |
| RT-10 | 2773 | D1 D2 | applicable | True | pass |
| RT-11 | 2787 | D1 D2 | applicable | True | pass |
| RT-12 | 2802 | D1 D2 | applicable | True | partial |
| RT-13 | 2816 | D1 D2 | applicable | True | not-assessed |
| RT-14 | 2827 | D1 D2 | applicable | True | partial |
| RT-15 | 2845 | D1 D2 | applicable | True | partial |
| RT-16 | 2861 | D1 D2 | applicable | True | fail |
| RT-17 | 2875 | D1 D2 | applicable | True | partial |
| RT-18 | 2890 | D1 D2 | applicable | True | partial |
| RT-19 | 2904 | D1 D2 | applicable | True | pass |
| RT-20 | 2920 | D1 D2 | applicable | True | not-assessed |
| MEM-01 | 2932 | D1 E H | applicable | True | partial |
| MEM-02 | 2945 | D1 E H | applicable | True | not-assessed |
| MEM-03 | 2956 | D1 E H | applicable | True | partial |
| MEM-04 | 2971 | D1 E H | applicable | True | partial |
| MEM-05 | 2983 | D1 E H | applicable | True | partial |
| MEM-06 | 2995 | D1 E H | applicable | True | partial |
| MEM-07 | 3009 | D1 E H | applicable | True | partial |
| MEM-08 | 3023 | D1 E H | applicable | True | not-assessed |
| MEM-09 | 3034 | D1 E H | applicable | True | not-assessed |
| MEM-10 | 3045 | D1 E H | applicable | True | not-assessed |
| MEM-11 | 3056 | D1 E H | applicable | True | not-assessed |
| MEM-12 | 3067 | D1 E H | applicable | True | not-assessed |
| MEM-13 | 3078 | D1 E H | applicable | True | not-assessed |
| MEM-14 | 3089 | D1 E H | applicable | True | not-assessed |
| MEM-15 | 3100 | D1 E H | applicable | True | partial |
| MEM-16 | 3114 | D1 E H | applicable | True | partial |
| MEM-17 | 3129 | D1 E H | applicable | True | partial |
| MEM-18 | 3144 | D1 E H | applicable | True | not-assessed |
| MEM-19 | 3155 | D1 E H | applicable | True | fail |
| MEM-20 | 3170 | D1 E H | applicable | True | fail |
| MEM-21 | 3183 | D1 E H | applicable | True | not-assessed |
| MEM-22 | 3194 | D1 E H | applicable | True | partial |
| MEM-23 | 3208 | D1 E H | applicable | True | not-assessed |
| MEM-24 | 3219 | D1 E H | applicable | True | partial |
| TRM-01 | 3233 | G2 | applicable | True | not-assessed |
| TRM-02 | 3248 | G2 | applicable | True | not-assessed |
| TRM-03 | 3263 | G2 | applicable | True | not-assessed |
| TRM-04 | 3278 | G2 | applicable | True | not-assessed |
| TRM-05 | 3293 | G2 | applicable | True | not-assessed |
| TRM-06 | 3308 | G2 | applicable | True | not-assessed |
| TRM-07 | 3323 | G2 | applicable | True | not-assessed |
| TRM-08 | 3338 | G2 | applicable | True | not-assessed |
| TRM-09 | 3352 | G2 | applicable | True | not-assessed |
| TRM-10 | 3367 | G2 | applicable | True | partial |
| TRM-11 | 3385 | G2 | applicable | True | not-assessed |
| TRM-12 | 3399 | G2 | applicable | True | not-assessed |
| TRM-13 | 3413 | G2 | applicable | True | not-assessed |
| TRM-14 | 3427 | G2 | applicable | True | not-assessed |
| TRM-15 | 3441 | G2 | applicable | True | not-assessed |
| TRM-16 | 3456 | G2 | applicable | True | not-assessed |
| TRM-17 | 3473 | G2 | applicable | True | not-assessed |
| MIE-01 | 3494 | A G1 | applicable | True | partial |
| MIE-02 | 3508 | A G1 | applicable | True | partial |
| MIE-03 | 3523 | A G1 | applicable | True | fail |
| MIE-04 | 3539 | A G1 | applicable | True | not-assessed |
| MIE-05 | 3550 | A G1 | applicable | True | partial |
| MIE-06 | 3566 | A G1 | applicable | True | partial |
| MIE-07 | 3581 | A G1 | applicable | True | not-assessed |
| HW-01 | 3593 | A | applicable | True | not-assessed |
| HW-02 | 3604 | A | applicable | True | fail |
| HW-03 | 3619 | A | applicable | True | fail |
| HW-04 | 3632 | A | applicable | True | fail |
| HW-05 | 3645 | A | applicable | True | not-assessed |
| HW-06 | 3656 | A | applicable | True | fail |
| HW-07 | 3669 | A | applicable | True | not-assessed |
| HW-08 | 3680 | A | applicable | True | not-assessed |
| HW-09 | 3691 | A | residual-risk | True | not-assessed |
| HW-10 | 3704 | A | residual-risk | True | not-assessed |
| HW-11 | 3717 | A | residual-risk | True | not-assessed |
| HW-12 | 3730 | A | applicable | True | not-assessed |
| HW-13 | 3741 | A | applicable | True | not-assessed |
| HW-14 | 3752 | A | applicable | True | not-assessed |
| ASY-01 | 3763 | A B1 | applicable | True | not-assessed |
| ASY-02 | 3775 | A B1 | applicable | True | not-assessed |
| ASY-03 | 3788 | A B1 | applicable | True | not-assessed |
| ASY-04 | 3801 | A B1 | applicable | True | not-assessed |
| ASY-05 | 3813 | A B1 | applicable | True | not-assessed |
| ASY-06 | 3825 | A B1 | applicable | True | not-assessed |
| ASY-07 | 3837 | A B1 | applicable | True | not-assessed |
| ASY-08 | 3849 | A B1 | not-applicable | True | not-assessed |
| ASY-09 | 3862 | A B1 | applicable | True | not-assessed |
| TX-01 | 3874 | G1 G2 | applicable | True | partial |
| TX-02 | 3892 | G1 G2 | applicable | True | pass |
| TX-03 | 3908 | G1 G2 | applicable | True | pass |
| TX-04 | 3925 | G1 G2 | applicable | True | partial |
| TX-05 | 3941 | G1 G2 | applicable | True | not-assessed |
| TX-06 | 3953 | G1 G2 | applicable | True | pass |
| TX-07 | 3969 | G1 G2 | applicable | True | pass |
| TX-08 | 3985 | G1 G2 | applicable | True | not-assessed |
| TX-09 | 3996 | G1 G2 | applicable | True | not-assessed |
| TX-10 | 4007 | G1 G2 | applicable | True | not-assessed |
| TX-11 | 4018 | G1 G2 | applicable | True | partial |
| TX-12 | 4032 | G1 G2 | applicable | True | partial |
| TX-13 | 4047 | G1 G2 | applicable | True | not-assessed |
| TX-14 | 4058 | G1 G2 | applicable | True | partial |
| TX-15 | 4072 | G1 G2 | applicable | True | partial |
| TX-16 | 4087 | G1 G2 | applicable | True | pass |
| TX-17 | 4108 | G1 G2 | applicable | True | not-assessed |
| TX-18 | 4119 | G1 G2 | applicable | True | partial |
| TX-19 | 4132 | G1 G2 | applicable | True | partial |
| TX-20 | 4145 | G1 G2 | applicable | True | partial |
| TX-21 | 4158 | G1 G2 | applicable | True | pass |
| TX-22 | 4175 | G1 G2 | applicable | True | partial |
| TX-23 | 4191 | G1 G2 | applicable | True | partial |
| TX-24 | 4209 | G1 G2 | applicable | True | partial |
| TX-25 | 4226 | G1 G2 | applicable | True | pass |
| TX-26 | 4246 | G1 G2 | applicable | True | partial |
| TX-27 | 4266 | G1 G2 | applicable | True | partial |
| TX-28 | 4283 | G1 G2 | applicable | True | partial |
| TX-29 | 4298 | G1 G2 | applicable | True | not-assessed |
| TX-30 | 4310 | G1 G2 | applicable | True | partial |
| API-01 | 4327 | F1 | applicable | True | partial |
| API-02 | 4342 | F1 | applicable | True | partial |
| API-03 | 4362 | F1 | applicable | True | partial |
| API-04 | 4377 | F1 | applicable | True | partial |
| API-05 | 4390 | F1 | applicable | True | partial |
| API-06 | 4404 | F1 | applicable | True | not-assessed |
| API-07 | 4416 | F1 | applicable | True | not-assessed |
| API-08 | 4427 | F1 | applicable | True | partial |
| API-09 | 4443 | F1 | applicable | True | partial |
| API-10 | 4458 | F1 | applicable | True | pass |
| API-11 | 4474 | F1 | applicable | True | not-assessed |
| API-12 | 4485 | F1 | applicable | True | not-assessed |
| API-13 | 4496 | F1 | applicable | True | not-assessed |
| API-14 | 4507 | F1 | applicable | True | partial |
| API-15 | 4521 | F1 | applicable | True | not-assessed |
| API-16 | 4532 | F1 | applicable | True | not-assessed |
| API-17 | 4543 | F1 | applicable | True | not-assessed |
| CRY-01 | 4554 | F2 | applicable | True | not-assessed |
| CRY-02 | 4566 | F2 | applicable | True | not-assessed |
| CRY-03 | 4578 | F2 | applicable | True | not-assessed |
| CRY-04 | 4589 | F2 | applicable | True | not-assessed |
| CRY-05 | 4600 | F2 | applicable | True | not-assessed |
| CRY-06 | 4611 | F2 | applicable | True | not-assessed |
| CRY-07 | 4622 | F2 | applicable | True | pass |
| CRY-08 | 4715 | F2 | applicable | True | not-assessed |
| CRY-09 | 4726 | F2 | applicable | True | pass |
| CRY-10 | 4780 | F2 | applicable | True | not-assessed |
| CRY-11 | 4791 | F2 | applicable | True | not-assessed |
| CRY-12 | 4802 | F2 | applicable | True | pass |
| CRY-13 | 4827 | F2 | applicable | True | not-assessed |
| CRY-14 | 4838 | F2 | applicable | True | not-assessed |
| CRY-15 | 4849 | F2 | applicable | True | partial |
| CRY-25 | 4868 | F2 | applicable | True | pass |
| CRY-16 | 4885 | F2 | applicable | True | partial |
| CRY-17 | 4900 | F2 | applicable | True | not-assessed |
| CRY-18 | 4911 | F2 | residual-risk | True | not-assessed |
| CRY-19 | 4923 | F2 | applicable | True | not-assessed |
| CRY-20 | 4935 | F2 | applicable | True | not-assessed |
| CRY-21 | 4949 | F2 | applicable | True | not-assessed |
| CRY-22 | 4960 | F2 | applicable | True | not-assessed |
| CRY-23 | 4971 | F2 | applicable | True | partial |
| CRY-24 | 4987 | F2 | applicable | True | not-assessed |
| CLIB-01 | 4998 | F2 | applicable | True | not-assessed |
| CLIB-02 | 5048 | F2 | applicable | True | fail |
| CLIB-03 | 5071 | F2 | applicable | True | not-assessed |
| CLIB-04 | 5084 | F2 | applicable | True | fail |
| CLIB-05 | 5100 | F2 | applicable | True | partial |
| CLIB-06 | 5116 | F2 | applicable | True | not-assessed |
| CLIB-07 | 5129 | F2 | applicable | True | not-assessed |
| CLIB-08 | 5142 | F2 | applicable | True | not-assessed |
| CLIB-09 | 5154 | F2 | residual-risk | True | not-assessed |
| CLIB-10 | 5167 | F2 | applicable | True | partial |
| CLIB-11 | 5183 | F2 | applicable | True | partial |
| CLIB-12 | 5199 | F2 | applicable | True | fail |
| CLIB-13 | 5215 | F2 | applicable | True | not-assessed |
| CLIB-14 | 5227 | F2 | applicable | True | partial |
| CLIB-15 | 5243 | F2 | applicable | True | partial |
| NVM-01 | 5302 | G1 | applicable | True | partial |
| NVM-02 | 5318 | G1 | applicable | True | partial |
| NVM-03 | 5337 | G1 | applicable | True | fail |
| NVM-04 | 5350 | G1 | applicable | True | not-assessed |
| NVM-05 | 5362 | G1 | applicable | True | not-assessed |
| NVM-06 | 5373 | G1 | applicable | True | not-assessed |
| FLT-01 | 5385 | H F1 | applicable | True | partial |
| FLT-02 | 5404 | H F1 | applicable | True | partial |
| FLT-03 | 5433 | H F1 | applicable | True | partial |
| FLT-04 | 5451 | H F1 | applicable | True | partial |
| FLT-05 | 5470 | H F1 | applicable | True | not-assessed |
| FLT-06 | 5486 | H F1 | applicable | True | pass |
| FLT-07 | 5503 | H F1 | applicable | True | not-assessed |
| FLT-08 | 5515 | H F1 | applicable | True | not-assessed |
| APDU-01 | 5526 | B1 | applicable | True | partial |
| APDU-02 | 5541 | B1 | applicable | True | partial |
| APDU-03 | 5556 | B1 | applicable | True | not-assessed |
| APDU-04 | 5568 | B1 | applicable | True | not-assessed |
| APDU-05 | 5581 | B1 | applicable | True | not-assessed |
| APDU-06 | 5594 | B1 | applicable | True | pass |
| APDU-07 | 5637 | B1 | applicable | True | not-assessed |
| APDU-08 | 5649 | B1 | applicable | True | not-assessed |
| APDU-09 | 5660 | B1 | applicable | True | not-assessed |
| APDU-10 | 5672 | B1 | applicable | True | not-assessed |
| APDU-11 | 5683 | B1 | applicable | True | not-assessed |
| APDU-12 | 5694 | B1 | applicable | True | not-assessed |
| APDU-13 | 5705 | B1 | applicable | True | pass |
| APDU-14 | 5722 | B1 | applicable | True | partial |
| APDU-15 | 5738 | B1 | applicable | True | not-assessed |
| APDU-16 | 5750 | B1 | applicable | True | not-assessed |
| APDU-17 | 5761 | B1 | applicable | True | not-assessed |
| APDU-18 | 5772 | B1 | applicable | True | not-assessed |
| APDU-19 | 5783 | B1 | not-applicable | True | not-assessed |
| APDU-20 | 5794 | B1 | applicable | True | not-assessed |
| APDU-21 | 5805 | B1 | applicable | True | partial |
| APDU-22 | 5822 | B1 | applicable | True | partial |
| APDU-23 | 5840 | B1 | applicable | True | not-assessed |
| APDU-24 | 5852 | B1 | applicable | True | partial |
| APDU-25 | 5869 | B1 | applicable | True | not-assessed |
| T1-01 | 5881 | B1 | applicable | True | not-assessed |
| T1-02 | 5894 | B1 | not-applicable | True | not-assessed |
| T1-03 | 5908 | B1 | not-applicable | True | not-assessed |
| T1-04 | 5922 | B1 | not-applicable | True | not-assessed |
| T1-05 | 5936 | B1 | not-applicable | True | not-assessed |
| T1-06 | 5950 | B1 | not-applicable | True | not-assessed |
| T1-07 | 5964 | B1 | not-applicable | True | not-assessed |
| T1-08 | 5977 | B1 | not-applicable | True | not-assessed |
| T1-09 | 5990 | B1 | applicable | True | not-assessed |
| T1-10 | 6003 | B1 | applicable | True | not-assessed |
| CL-01 | 6017 | B1 | not-applicable | True | not-assessed |
| CL-02 | 6030 | B1 | not-applicable | True | not-assessed |
| CL-03 | 6042 | B1 | not-applicable | True | not-assessed |
| CL-04 | 6054 | B1 | not-applicable | True | not-assessed |
| CL-05 | 6068 | B1 | not-applicable | True | not-assessed |
| CL-06 | 6080 | B1 | not-applicable | True | not-assessed |
| CL-07 | 6093 | B1 | not-applicable | True | not-assessed |
| CL-08 | 6105 | B1 | not-applicable | True | not-assessed |
| CCID-01 | 6117 | B1 | applicable | True | pass |
| CCID-02 | 6134 | B1 | applicable | True | partial |
| CCID-03 | 6176 | B1 | applicable | True | not-assessed |
| CCID-04 | 6188 | B1 | applicable | True | not-assessed |
| CCID-05 | 6201 | B1 | applicable | True | not-assessed |
| CCID-06 | 6215 | B1 | applicable | True | not-assessed |
| CCID-07 | 6229 | B1 | applicable | True | not-assessed |
| CCID-08 | 6242 | B1 | applicable | True | partial |
| CCID-09 | 6261 | B1 | applicable | True | not-assessed |
| CCID-10 | 6274 | B1 | applicable | True | not-assessed |
| CCID-11 | 6287 | B1 | applicable | True | not-assessed |
| CCID-12 | 6301 | B1 | applicable | True | not-assessed |
| CCID-13 | 6314 | B1 | applicable | True | not-assessed |
| CCID-14 | 6327 | B1 | applicable | True | not-assessed |
| CCID-15 | 6338 | B1 | residual-risk | True | not-assessed |
| CCID-16 | 6353 | B1 | not-applicable | True | not-assessed |
| MIF-01 | 6367 | B1 | not-applicable | True | not-assessed |
| MIF-02 | 6382 | B1 | not-applicable | True | not-assessed |
| MIF-03 | 6398 | B1 | not-applicable | True | not-assessed |
| MIF-04 | 6413 | B1 | not-applicable | True | not-assessed |
| GP-01 | 6428 | B2 | applicable | True | not-assessed |
| GP-02 | 6443 | B2 | applicable | True | pass |
| GP-03 | 6473 | B2 | applicable | True | pass |
| GP-04 | 6509 | B2 | applicable | True | not-assessed |
| GP-05 | 6522 | B2 | not-applicable | True | not-assessed |
| GP-06 | 6535 | B2 | applicable | True | not-assessed |
| GP-07 | 6547 | B2 | applicable | True | partial |
| GP-08 | 6564 | B2 | applicable | True | partial |
| RES-01 | 6581 | H | applicable | True | not-assessed |
| RES-02 | 6592 | H | applicable | True | not-assessed |
| RES-03 | 6603 | H | applicable | True | partial |
| RES-04 | 6622 | H | applicable | True | not-assessed |
| RES-05 | 6633 | H | applicable | True | not-assessed |
| RES-06 | 6644 | H | applicable | True | not-assessed |
| RES-07 | 6655 | H | applicable | True | not-assessed |
| RES-08 | 6666 | H | applicable | True | not-assessed |
| RES-09 | 6677 | H | applicable | True | not-assessed |
| RES-10 | 6688 | H | applicable | True | not-assessed |
| RES-11 | 6699 | H | applicable | True | not-assessed |
| RES-12 | 6710 | H | applicable | True | partial |
| RES-13 | 6733 | H | applicable | True | not-assessed |
| RES-14 | 6744 | H | applicable | True | not-assessed |
| RES-15 | 6755 | H | applicable | True | not-assessed |
| RES-16 | 6766 | H | applicable | True | not-assessed |
| RES-17 | 6777 | H | applicable | True | not-assessed |
| RES-18 | 6795 | H | applicable | True | not-assessed |
| RES-19 | 6806 | H | applicable | True | not-assessed |
| RES-20 | 6818 | H | applicable | True | not-assessed |
| COV-01 | 6830 | H A | applicable | True | not-assessed |
| COV-02 | 6842 | H A | applicable | True | not-assessed |
| COV-03 | 6855 | H A | applicable | True | not-assessed |
| COV-04 | 6867 | H A | applicable | True | not-assessed |
| COV-05 | 6879 | H A | applicable | True | not-assessed |
| COV-06 | 6891 | H A | applicable | True | not-assessed |
| SRX-01 | 6904 | H | applicable | True | not-assessed |
| SRX-02 | 6917 | H | applicable | True | not-assessed |
| SRX-03 | 6930 | H | applicable | True | fail |
| SRX-04 | 6945 | H | applicable | True | partial |
| SRX-05 | 6962 | H | applicable | True | partial |
| SRX-06 | 6978 | H | applicable | True | not-assessed |
| SRX-07 | 6990 | H | applicable | True | not-assessed |
| LIFE-01 | 7002 | G1 B2 | applicable | True | pass |
| LIFE-02 | 7018 | G1 B2 | applicable | True | not-assessed |
| LIFE-03 | 7029 | G1 B2 | applicable | True | partial |
| LIFE-04 | 7043 | G1 B2 | applicable | True | partial |
| LIFE-05 | 7058 | G1 B2 | applicable | True | pass |
| LIFE-06 | 7072 | G1 B2 | applicable | True | not-assessed |
| LIFE-07 | 7083 | G1 B2 | applicable | True | not-assessed |
| LIFE-08 | 7094 | G1 B2 | applicable | True | partial |
| LIFE-09 | 7109 | G1 B2 | applicable | True | partial |
| LIFE-10 | 7124 | G1 B2 | applicable | True | partial |
| LIFE-11 | 7138 | G1 B2 | applicable | True | partial |
| LIFE-12 | 7153 | G1 B2 | applicable | True | not-assessed |
| LIFE-13 | 7164 | G1 B2 | applicable | True | partial |
| LIFE-14 | 7178 | G1 B2 | applicable | True | partial |
| LIFE-15 | 7193 | G1 B2 | applicable | True | partial |
| LIFE-16 | 7208 | G1 B2 | applicable | True | not-assessed |
| PRV-01 | 7219 | B2 A | applicable | True | fail |
| PRV-02 | 7237 | B2 A | applicable | True | partial |
| PRV-03 | 7253 | B2 A | applicable | True | fail |
| PRV-04 | 7269 | B2 A | not-applicable | True | not-assessed |
| PRV-05 | 7281 | B2 A | applicable | True | not-assessed |
| PRV-06 | 7293 | B2 A | applicable | True | not-assessed |
| PRV-07 | 7305 | B2 A | applicable | True | not-assessed |
| UPD-01 | 7316 | A G1 | applicable | True | fail |
| UPD-02 | 7331 | A G1 | applicable | True | fail |
| UPD-03 | 7347 | A G1 | applicable | True | fail |
| UPD-04 | 7365 | A G1 | applicable | True | fail |
| UPD-05 | 7382 | A G1 | applicable | True | fail |
| UPD-06 | 7397 | A G1 | applicable | True | not-assessed |
| UPD-07 | 7409 | A G1 | applicable | True | fail |
| UPD-08 | 7424 | A G1 | applicable | True | fail |
| TOOL-01 | 7440 | V C1 | applicable | True | partial |
| TOOL-02 | 7454 | V C2 | applicable | True | not-assessed |
| TOOL-03 | 7465 | V C2 | applicable | True | partial |
| TOOL-04 | 7479 | V D1 | applicable | True | partial |
| TOOL-05 | 7492 | V E | applicable | True | pass |
| TOOL-06 | 7505 | V E | applicable | True | not-assessed |
| TOOL-07 | 7516 | V G1 | applicable | True | pass |
| TOOL-08 | 7530 | V G1 | applicable | True | not-assessed |
| TOOL-09 | 7541 | V G1 | applicable | True | not-assessed |
| TOOL-10 | 7552 | V B1 | applicable | True | partial |
| TOOL-11 | 7565 | V H | applicable | True | partial |
| TOOL-12 | 7579 | V G2 | applicable | True | not-assessed |
| TOOL-13 | 7590 | V H | applicable | True | not-assessed |
| TOOL-14 | 7601 | V D1 | applicable | True | not-assessed |
| TOOL-15 | 7612 | V P | applicable | True | partial |
| TOOL-16 | 7626 | V P | applicable | True | partial |
| TOOL-17 | 7639 | V H | applicable | True | not-assessed |
| TOOL-18 | 7650 | V A | applicable | True | not-assessed |
| TOOL-19 | 7661 | V B1 | applicable | True | not-assessed |
| TOOL-20 | 7672 | V B1 | not-applicable | True | not-assessed |
| TOOL-21 | 7684 | V H | applicable | True | not-assessed |
| TOOL-22 | 7695 | V H | applicable | True | not-assessed |
| TOOL-23 | 7706 | V F2 | applicable | True | not-assessed |
| AT-01 | 7717 | V C1 | applicable | True | pass |
| AT-02 | 7730 | V C2 | applicable | True | not-assessed |
| AT-03 | 7741 | V C2 | applicable | True | not-assessed |
| AT-04 | 7752 | V D1 | applicable | True | not-assessed |
| AT-05 | 7763 | V E | applicable | True | not-assessed |
| AT-06 | 7774 | V E | applicable | True | not-assessed |
| AT-07 | 7785 | V E | applicable | True | not-assessed |
| AT-08 | 7796 | V E | applicable | True | not-assessed |
| AT-09 | 7807 | V D2 | applicable | True | not-assessed |
| AT-10 | 7818 | V E | applicable | True | pass |
| AT-11 | 7831 | V F1 | applicable | True | not-assessed |
| AT-12 | 7842 | V A | applicable | True | not-assessed |
| AT-13 | 7853 | V G2 | applicable | True | not-assessed |
| AT-14 | 7864 | V G2 | applicable | True | not-assessed |
| AT-15 | 7875 | V G2 | applicable | True | not-assessed |
| AT-16 | 7886 | V G1 | applicable | True | pass |
| AT-17 | 7901 | V G1 | applicable | True | not-assessed |
| AT-18 | 7912 | V G1 | applicable | True | not-assessed |
| AT-19 | 7923 | V C2 | applicable | True | not-assessed |
| AT-20 | 7934 | V F2 | applicable | True | not-assessed |
| AT-21 | 7945 | V G2 | applicable | True | partial |
| AT-22 | 7959 | V B2 | applicable | True | not-assessed |
| AT-23 | 7970 | V A | applicable | True | not-assessed |
| AT-24 | 7981 | V H | applicable | True | not-assessed |
| AT-25 | 7992 | V C2 | applicable | True | not-assessed |
| AT-26 | 8003 | V H | applicable | True | not-assessed |
| AT-27 | 8014 | V H | applicable | True | not-assessed |
| AT-28 | 8025 | V D1 | applicable | True | not-assessed |
| AT-29 | 8036 | V G1 | applicable | True | not-assessed |
| AT-30 | 8047 | V G1 | applicable | True | not-assessed |
| AT-31 | 8058 | V G2 | applicable | True | not-assessed |
| AT-32 | 8069 | V B1 | not-applicable | True | not-assessed |
| AT-33 | 8080 | V G2 | applicable | True | not-assessed |
| AT-34 | 8091 | V F2 | residual-risk | True | not-assessed |
| AT-35 | 8103 | V H | applicable | True | not-assessed |
| AT-36 | 8114 | V A | applicable | True | not-assessed |
| AT-37 | 8125 | V A | applicable | True | not-assessed |
| AT-38 | 8136 | V G1 | applicable | True | not-assessed |
| AT-39 | 8147 | V H | applicable | True | not-assessed |
| AT-40 | 8158 | V A | applicable | True | partial |
| AT-41 | 8173 | V B1 | applicable | True | not-assessed |
| AT-42 | 8184 | V B1 | applicable | True | partial |
| AT-43 | 8198 | V B1 | applicable | True | not-assessed |
| AT-44 | 8209 | V B1 | not-applicable | True | not-assessed |
| AT-45 | 8220 | V B1 | applicable | True | not-assessed |
| AT-46 | 8231 | V G2 | applicable | True | not-assessed |
| AT-47 | 8242 | V B2 | applicable | True | partial |
| AT-48 | 8256 | V F2 | applicable | True | not-assessed |
| AT-49 | 8267 | V F2 | applicable | True | not-assessed |
| AT-50 | 8278 | V C2 | applicable | True | not-assessed |
| AT-51 | 8289 | V H | applicable | True | not-assessed |
| AT-52 | 8300 | V H | applicable | True | not-assessed |
| AT-53 | 8311 | V H | applicable | True | not-assessed |
| AT-54 | 8322 | V A | applicable | True | not-assessed |
| AT-55 | 8333 | V F1 | applicable | True | partial |
| AT-56 | 8348 | V G1 | applicable | True | not-assessed |
| AT-57 | 8359 | V H | applicable | True | not-assessed |
| AT-58 | 8370 | V B2 | applicable | True | not-assessed |
| AT-59 | 8381 | V A | applicable | True | not-assessed |
| AT-60 | 8392 | V G2 | applicable | True | not-assessed |
| AT-61 | 8403 | V C1 | applicable | True | not-assessed |
| AT-62 | 8414 | V F2 | applicable | True | not-assessed |
| MECH-01 | 8425 | C1 | applicable | True | pass |
| MECH-02 | 8439 | C2 | applicable | True | fail |
| MECH-03 | 8452 | D1 | applicable | True | not-assessed |
| MECH-04 | 8463 | E | applicable | True | not-assessed |
| MECH-05 | 8474 | E | applicable | True | not-assessed |
| MECH-06 | 8485 | A | applicable | True | not-assessed |
| MECH-07 | 8496 | E | applicable | True | not-assessed |
| MECH-08 | 8507 | D2 | applicable | True | not-assessed |
| MECH-09 | 8518 | D1 | applicable | True | partial |
| MECH-10 | 8533 | A | applicable | True | not-assessed |
| MECH-11 | 8544 | G1 | applicable | True | not-assessed |
| MECH-12 | 8555 | G1 | applicable | True | not-assessed |
| MECH-13 | 8566 | G2 | applicable | True | not-assessed |
| MECH-14 | 8577 | G2 | applicable | True | not-assessed |
| MECH-15 | 8588 | H | applicable | True | not-assessed |
| MECH-16 | 8599 | B2 | applicable | True | partial |
| MECH-17 | 8613 | F1 | applicable | True | partial |
| MECH-18 | 8627 | B1 | applicable | True | pass |
| DEV-01 | 8642 | V H | applicable | True | pass |
| DEV-02 | 8655 | V H | applicable | True | not-assessed |
| DEV-03 | 8666 | V H | applicable | True | not-assessed |
| DEV-04 | 8677 | V H | applicable | True | not-assessed |
| DEV-05 | 8689 | V H | applicable | True | partial |
| DEV-06 | 8703 | V H | applicable | True | not-assessed |
| DEV-07 | 8714 | V H | applicable | True | not-assessed |
| DEV-08 | 8725 | V H | applicable | True | not-assessed |
| DEV-09 | 8736 | V H | applicable | True | not-assessed |
| DEV-10 | 8747 | V H | applicable | True | not-assessed |
| DEV-11 | 8758 | V H | applicable | True | not-assessed |
| DEV-12 | 8769 | V H | applicable | True | not-assessed |
| DEV-13 | 8780 | V H | applicable | True | partial |
| DEV-14 | 8794 | V H | applicable | True | pass |
| DEV-15 | 8808 | V H | applicable | True | fail |
| DEV-16 | 8823 | V H | applicable | True | not-assessed |
| DEV-17 | 8834 | V H | applicable | True | not-assessed |
| DEV-18 | 8845 | V H | applicable | True | not-assessed |
| DEV-19 | 8856 | V H | applicable | True | not-assessed |
| DEV-20 | 8867 | V H | applicable | True | not-assessed |
| DEV-21 | 8878 | V H | applicable | True | partial |
| DEV-22 | 8892 | V H | applicable | True | partial |
