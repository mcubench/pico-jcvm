# Assessed task list — archived

Historical snapshot. Use [TODO](../../../TODO.md) to choose work.

Reviewed on 2026-12-10 against `fd3fdb7a`. Pick an existing task ID where
one is listed. Each worklist records the current disposition, what remains,
and the evidence required to finish. [TODO](../../../TODO.md) retains priorities
and task ownership. [Handoff](../../HANDOFF.md) records current hardware
and campaign state. [External requests](../../EXT_REQUESTS.md) hold
work that needs the owner or a different environment.

| Worklist | Scope |
| --- | --- |
| [Product and integration](product.md) | Main TODO CAP, persistence, API, GP, host and release tasks, including compacted physical cases |
| [Review and performance](reviews.md) | December review fixes, daily reviews, November review acceptance, and measurements |
| [Security plans](security-plans.md) | Validation steps, findings and coverage plans, requirement evidence, and decision gates |
| [Project plans](project-plans.md) | Diagnostics, fixture and naming migration, host checkpointing, startup and deployment |

## Priorities as recorded on December 10

1. **Firmware work that can proceed offline.** Use DR-09-ALLOC and
   CAPIN-01/05/06 for the outstanding invariant and correctness work.
   DR-09-KAT and DR-09-ARRAY-LEGACY have scoped completion evidence.
   The review worklist records the remaining security and migration work.
2. **Harness and documentation work that can proceed independently.**
   Use DR-09-SELECT, DR-09-BUILDERS, DR-09-PCSC's mixed-selection case,
   and DR-10-PLAN. SP-SECURITY-DOCS carries the broader plan reconciliation.
   Reuse the archived VPCD 36/36 and physical 12/12 tier evidence.
3. **Coordinate physical work through one handoff.** Pair CAPIN-04 with
   RV-01/RV-60. Group the API and context checks on a candidate with its
   exact pins. Treat controlled tear work under PERSIST-03 as gated on
   the power-cut equipment. Associate release evidence with the exact normal
   empty-card image under AC-02 and PLAN-DIAG-RELEASE.
4. **Keep external dependencies with their owners.** Windows campaigns,
   cutover, missing XDH and legacy inputs, and raw CCID access already have
   destinations. Assign preparation and evidence review while waiting.

These worklists use source inspection and existing logs. An implementation
can be present while current-image physical acceptance remains open. Formal
security status and applicability stay in the requirements workflow.
