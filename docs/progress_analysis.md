# Pico 2 JCVM development progress

**2026-10-09 to 2026-12-21 · 74 calendar days · 4,740 Git commits.**

Commit mix by primary category is 623 implementation, 252 fix, 294 debugging, 770 testing, 2,598 documentation, 203 maintenance. The progress log contains 1,999 unique task records with recorded minutes and 1,363 with no usable duration. The validation log identifies 788 simulator and 661 local physical-token test records. A record can appear in both testing totals.

## Milestones

Draw arrows from start to end. An empty end date denotes an ongoing phase. Use the cutoff as its visible endpoint. Release dates come from the tags. November 24 contains both the v0.2 release and the start of PQC development.

| Start | End | Milestone | Repository evidence |
| --- | --- | --- | --- |
| 2026-10-09 | 2026-11-05 | Initial functional implementation | `v0.1` · `77cc73d35a54` |
| 2026-11-05 | 2026-11-24 | Improved stability and garbage collection | `v0.2` · `03506787549a` · [release notes](../RELEASE_NOTES_v0.2.md) |
| 2026-11-24 | 2026-11-29 | PQC cryptography and Java Card 3.2 preview | `46e8316a` (backend), `85342a92` (specification), `v0.3` · `c6445d7dbae6` · [release notes](../RELEASE_NOTES_v0.3.md) |
| 2026-11-30 | 2026-12-05 | Post-v0.3 security review and regression testing | `a0fcc8ee` (card locking), `aed227a8` (cipher keys), `db8f2d1b` (transaction recovery), `74ffed7d` (key ownership) |
| 2026-12-06 |  | Security-focused review (kimi-k3 and Mythos 5.2) and fixes | [Kimi review](review_kimi_20261205.md), [Mythos 5.2 review](reviews/review_rt_mythos5.2_20261215.md), [aggregation](review_claude_kimi_glm53_aggregated_20261206.md), `95cbbe21` |

## External Windows testing

Use a separate annotation lane. The status applies to the named scope. Dates reflect the recorded evidence or bundle preparation when the execution date is unavailable.

| Date | Status | Event | Repository evidence |
| --- | --- | --- | --- |
| 2026-10-24 | Staged | First symmetric and asymmetric Windows bundles | [`symm-crypto-windows-only-package`](../progress.md#L11185) |
| 2026-11-03 | Partial | Reader activation and GPPro APDU exchange on Windows | [`ac01-windows-gppro-evidence-20261103`](../progress.md#L21243), `c6a38d4b772c` |
| 2026-11-21 | Staged | v0.2-rc1 max_crypto external test candidate | [`20261121-1534-release-candidate-v0.2-rc1`](../progress.md#L33412), `81c7ac5d0d86` |
| 2026-11-26 | Partial | Returned jc32 PQC support and performance evidence | `87c2b44ff002` |
| 2026-11-29 | Verified | Exact v0.3 normal image Windows campaign | [`20261129-1923-v03-normal-windows-return`](../progress.md#L35386), `11f88847a912` |
| 2026-12-05 | Verified | Focused DELETE, reconnect retry, and scoped jc32 PQC | [`20261205-1017-windows-delete-reconnect-return`](../progress.md#L42178), `1e0395b6e2e5`, `dbd661aa7e21`, `5a13c1e2fc54` |

## Daily commits

Stack the six categories and use Total in the tooltip. Use Month start for dashed month separators. Dates use Git author timestamps in Europe/Prague. Each reachable commit contributes once. Classification uses conventional prefixes, subject wording, and changed paths. Evidence backfill and documentation commits count here.

| Date | Month start | Total | Implementation | Fix | Debugging | Testing | Documentation | Maintenance |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-10-09 |  | 55 | 11 | 13 | 0 | 2 | 27 | 2 |
| 2026-10-10 |  | 66 | 7 | 2 | 3 | 1 | 49 | 4 |
| 2026-10-11 |  | 141 | 21 | 9 | 7 | 1 | 96 | 7 |
| 2026-10-12 |  | 20 | 9 | 0 | 0 | 0 | 11 | 0 |
| 2026-10-13 |  | 2 | 0 | 0 | 1 | 0 | 1 | 0 |
| 2026-10-14 |  | 98 | 13 | 6 | 0 | 3 | 73 | 3 |
| 2026-10-15 |  | 61 | 2 | 2 | 1 | 5 | 47 | 4 |
| 2026-10-16 |  | 78 | 8 | 3 | 0 | 10 | 52 | 5 |
| 2026-10-17 |  | 70 | 5 | 6 | 1 | 3 | 51 | 4 |
| 2026-10-18 |  | 84 | 26 | 3 | 1 | 5 | 49 | 0 |
| 2026-10-19 |  | 95 | 15 | 3 | 0 | 16 | 58 | 3 |
| 2026-10-20 |  | 42 | 2 | 5 | 0 | 4 | 31 | 0 |
| 2026-10-21 |  | 31 | 1 | 6 | 0 | 0 | 21 | 3 |
| 2026-10-22 |  | 7 | 2 | 0 | 0 | 1 | 3 | 1 |
| 2026-10-23 |  | 35 | 4 | 1 | 0 | 10 | 19 | 1 |
| 2026-10-24 |  | 44 | 9 | 2 | 0 | 3 | 29 | 1 |
| 2026-10-25 |  | 143 | 8 | 6 | 3 | 19 | 102 | 5 |
| 2026-10-26 |  | 37 | 11 | 0 | 0 | 3 | 23 | 0 |
| 2026-10-27 |  | 60 | 9 | 5 | 0 | 10 | 36 | 0 |
| 2026-10-28 |  | 18 | 2 | 2 | 0 | 0 | 14 | 0 |
| 2026-10-29 |  | 79 | 15 | 1 | 0 | 0 | 63 | 0 |
| 2026-10-30 |  | 181 | 24 | 9 | 2 | 9 | 131 | 6 |
| 2026-10-31 |  | 122 | 11 | 7 | 0 | 14 | 80 | 10 |
| 2026-11-01 | yes | 108 | 15 | 3 | 1 | 12 | 71 | 6 |
| 2026-11-02 |  | 126 | 17 | 2 | 0 | 15 | 88 | 4 |
| 2026-11-03 |  | 106 | 10 | 5 | 2 | 15 | 72 | 2 |
| 2026-11-04 |  | 93 | 22 | 9 | 0 | 3 | 56 | 3 |
| 2026-11-05 |  | 69 | 5 | 4 | 1 | 5 | 48 | 6 |
| 2026-11-06 |  | 157 | 12 | 9 | 9 | 41 | 79 | 7 |
| 2026-11-07 |  | 143 | 12 | 9 | 2 | 22 | 98 | 0 |
| 2026-11-08 |  | 99 | 12 | 8 | 3 | 10 | 65 | 1 |
| 2026-11-09 |  | 53 | 1 | 2 | 1 | 8 | 41 | 0 |
| 2026-11-10 |  | 27 | 0 | 9 | 2 | 2 | 14 | 0 |
| 2026-11-11 |  | 94 | 3 | 7 | 0 | 20 | 63 | 1 |
| 2026-11-12 |  | 130 | 4 | 8 | 2 | 17 | 97 | 2 |
| 2026-11-13 |  | 43 | 2 | 10 | 2 | 13 | 12 | 4 |
| 2026-11-14 |  | 48 | 4 | 6 | 1 | 11 | 24 | 2 |
| 2026-11-15 |  | 38 | 0 | 4 | 1 | 5 | 28 | 0 |
| 2026-11-16 |  | 4 | 1 | 0 | 0 | 1 | 2 | 0 |
| 2026-11-17 |  | 72 | 9 | 5 | 1 | 11 | 31 | 15 |
| 2026-11-18 |  | 61 | 6 | 0 | 1 | 7 | 40 | 7 |
| 2026-11-19 |  | 23 | 6 | 0 | 0 | 6 | 10 | 1 |
| 2026-11-20 |  | 33 | 10 | 4 | 0 | 6 | 12 | 1 |
| 2026-11-21 |  | 64 | 17 | 1 | 0 | 15 | 30 | 1 |
| 2026-11-22 |  | 13 | 4 | 0 | 2 | 1 | 6 | 0 |
| 2026-11-23 |  | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| 2026-11-24 |  | 17 | 5 | 2 | 0 | 1 | 8 | 1 |
| 2026-11-25 |  | 15 | 3 | 0 | 0 | 6 | 5 | 1 |
| 2026-11-26 |  | 24 | 4 | 0 | 1 | 1 | 14 | 4 |
| 2026-11-27 |  | 31 | 7 | 1 | 0 | 15 | 6 | 2 |
| 2026-11-28 |  | 68 | 8 | 6 | 0 | 19 | 26 | 9 |
| 2026-11-29 |  | 65 | 10 | 3 | 0 | 15 | 26 | 11 |
| 2026-11-30 |  | 73 | 17 | 5 | 1 | 22 | 20 | 8 |
| 2026-12-01 | yes | 109 | 21 | 1 | 5 | 43 | 34 | 5 |
| 2026-12-02 |  | 2 | 0 | 0 | 0 | 0 | 2 | 0 |
| 2026-12-03 |  | 87 | 5 | 1 | 61 | 13 | 6 | 1 |
| 2026-12-04 |  | 93 | 11 | 0 | 69 | 10 | 2 | 1 |
| 2026-12-05 |  | 128 | 0 | 0 | 99 | 17 | 11 | 1 |
| 2026-12-06 |  | 16 | 6 | 3 | 0 | 3 | 2 | 2 |
| 2026-12-07 |  | 7 | 4 | 0 | 0 | 1 | 2 | 0 |
| 2026-12-08 |  | 17 | 5 | 2 | 0 | 5 | 5 | 0 |
| 2026-12-09 |  | 14 | 4 | 1 | 0 | 3 | 5 | 1 |
| 2026-12-10 |  | 59 | 9 | 3 | 1 | 20 | 26 | 0 |
| 2026-12-11 |  | 114 | 9 | 4 | 1 | 61 | 37 | 2 |
| 2026-12-12 |  | 154 | 20 | 7 | 4 | 47 | 67 | 9 |
| 2026-12-13 |  | 180 | 40 | 7 | 0 | 46 | 74 | 13 |
| 2026-12-14 |  | 103 | 21 | 2 | 0 | 17 | 62 | 1 |
| 2026-12-15 |  | 80 | 10 | 1 | 1 | 18 | 47 | 3 |
| 2026-12-16 |  | 23 | 0 | 1 | 0 | 1 | 21 | 0 |
| 2026-12-17 |  | 5 | 0 | 1 | 0 | 1 | 3 | 0 |
| 2026-12-18 |  | 16 | 2 | 0 | 1 | 5 | 6 | 2 |
| 2026-12-19 |  | 31 | 4 | 0 | 0 | 2 | 23 | 2 |
| 2026-12-20 |  | 8 | 2 | 0 | 0 | 3 | 3 | 0 |
| 2026-12-21 |  | 25 | 6 | 5 | 0 | 10 | 2 | 2 |

## Daily work and local testing

Dates use the progress heading. Minutes sum recorded task durations, including historical bare-minute shorthand on dated records with a timing field. A blank Minutes cell means no recorded duration. A zero means an explicit recorded zero. Timing gaps, ranges, and test-runtime-only entries contribute no minutes. Summed task effort can overlap. Records counts distinct steps after excluding reference-only backfills. Simulator and Physical count validation records with evidence of a test execution, including failed runs. These counts are conservative text classifications. They can miss evidence written in an unusual format. Windows events appear in their own table.

| Date | Records | Timed records | Missing minutes | Minutes | Simulator | Physical |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-10-09 | 25 | 0 | 25 |  | 0 | 0 |
| 2026-10-10 | 40 | 0 | 40 |  | 0 | 10 |
| 2026-10-11 | 71 | 0 | 71 |  | 0 | 32 |
| 2026-10-12 | 10 | 0 | 10 |  | 0 | 9 |
| 2026-10-13 | 1 | 0 | 1 |  | 0 | 0 |
| 2026-10-14 | 49 | 0 | 49 |  | 5 | 11 |
| 2026-10-15 | 37 | 0 | 37 |  | 11 | 9 |
| 2026-10-16 | 45 | 0 | 45 |  | 14 | 3 |
| 2026-10-17 | 35 | 0 | 35 |  | 5 | 14 |
| 2026-10-18 | 42 | 0 | 42 |  | 22 | 9 |
| 2026-10-19 | 45 | 0 | 45 |  | 17 | 6 |
| 2026-10-20 | 22 | 0 | 22 |  | 3 | 9 |
| 2026-10-21 | 60 | 0 | 60 |  | 10 | 10 |
| 2026-10-22 | 78 | 0 | 78 |  | 28 | 4 |
| 2026-10-23 | 26 | 0 | 26 |  | 8 | 9 |
| 2026-10-24 | 25 | 0 | 25 |  | 5 | 7 |
| 2026-10-25 | 70 | 0 | 70 |  | 10 | 19 |
| 2026-10-26 | 16 | 0 | 16 |  | 7 | 5 |
| 2026-10-27 | 32 | 5 | 27 | 96 | 11 | 5 |
| 2026-10-28 | 9 | 9 | 0 | 151 | 3 | 3 |
| 2026-10-29 | 39 | 39 | 0 | 572 | 17 | 4 |
| 2026-10-30 | 99 | 98 | 1 | 931 | 25 | 28 |
| 2026-10-31 | 59 | 59 | 0 | 745 | 17 | 14 |
| 2026-11-01 | 56 | 56 | 0 | 721 | 22 | 11 |
| 2026-11-02 | 72 | 72 | 0 | 1179 | 15 | 21 |
| 2026-11-03 | 58 | 58 | 0 | 1043 | 18 | 19 |
| 2026-11-04 | 43 | 42 | 1 | 1092 | 19 | 9 |
| 2026-11-05 | 41 | 35 | 6 | 663 | 17 | 9 |
| 2026-11-06 | 91 | 91 | 0 | 1003 | 38 | 6 |
| 2026-11-07 | 112 | 112 | 0 | 1001 | 32 | 4 |
| 2026-11-08 | 67 | 67 | 0 | 1089 | 19 | 7 |
| 2026-11-09 | 31 | 31 | 0 | 714 | 10 | 1 |
| 2026-11-10 | 22 | 21 | 1 | 1043 | 10 | 1 |
| 2026-11-11 | 58 | 58 | 0 | 774 | 11 | 3 |
| 2026-11-12 | 69 | 69 | 0 | 907 | 14 | 6 |
| 2026-11-13 | 41 | 41 | 0 | 648 | 13 | 3 |
| 2026-11-14 | 48 | 48 | 0 | 839 | 3 | 4 |
| 2026-11-15 | 35 | 35 | 0 | 434 | 3 | 0 |
| 2026-11-16 | 4 | 4 | 0 | 205 | 3 | 1 |
| 2026-11-17 | 71 | 71 | 0 | 796 | 8 | 14 |
| 2026-11-18 | 60 | 59 | 1 | 783 | 6 | 6 |
| 2026-11-19 | 22 | 22 | 0 | 625 | 4 | 13 |
| 2026-11-20 | 32 | 28 | 4 | 402 | 11 | 4 |
| 2026-11-21 | 62 | 53 | 9 | 338 | 24 | 3 |
| 2026-11-22 | 13 | 12 | 1 | 90 | 2 | 3 |
| 2026-11-23 | 3 | 1 | 2 | 53 | 1 | 2 |
| 2026-11-24 | 16 | 11 | 5 | 200 | 1 | 3 |
| 2026-11-25 | 15 | 14 | 1 | 350 | 3 | 2 |
| 2026-11-26 | 24 | 21 | 3 | 150 | 5 | 3 |
| 2026-11-27 | 32 | 3 | 29 | 76 | 2 | 7 |
| 2026-11-28 | 44 | 43 | 1 | 709 | 6 | 4 |
| 2026-11-29 | 66 | 66 | 0 | 1434 | 15 | 20 |
| 2026-11-30 | 85 | 82 | 3 | 1669 | 18 | 32 |
| 2026-12-01 | 107 | 9 | 98 | 70 | 23 | 30 |
| 2026-12-02 | 2 | 1 | 1 | 1 | 0 | 0 |
| 2026-12-03 | 86 | 41 | 45 | 91 | 11 | 0 |
| 2026-12-04 | 95 | 82 | 13 | 118 | 14 | 1 |
| 2026-12-05 | 130 | 30 | 100 | 35 | 13 | 0 |
| 2026-12-06 | 16 | 0 | 16 |  | 7 | 9 |
| 2026-12-07 | 5 | 0 | 5 |  | 5 | 5 |
| 2026-12-08 | 14 | 0 | 14 |  | 8 | 7 |
| 2026-12-09 | 14 | 1 | 13 | 62 | 4 | 3 |
| 2026-12-10 | 60 | 49 | 11 | 390 | 6 | 15 |
| 2026-12-11 | 94 | 78 | 16 | 613 | 41 | 35 |
| 2026-12-12 | 111 | 96 | 15 | 1149 | 26 | 38 |
| 2026-12-13 | 116 | 44 | 72 | 786 | 22 | 34 |
| 2026-12-14 | 88 | 0 | 88 |  | 27 | 29 |
| 2026-12-15 | 1 | 0 | 1 |  | 0 | 0 |
| 2026-12-16 | 22 | 8 | 14 | 52 | 0 | 4 |
| 2026-12-17 | 4 | 1 | 3 | 4 | 0 | 0 |
| 2026-12-18 | 15 | 6 | 9 | 168 | 6 | 4 |
| 2026-12-19 | 21 | 15 | 6 | 73 | 1 | 1 |
| 2026-12-20 | 16 | 1 | 15 | 8 | 1 | 2 |
| 2026-12-21 | 17 | 1 | 16 | 25 | 2 | 3 |

## Model periods

Use one lane for the shared Claude + GPT label and separate version lanes within Claude, GPT, and Open-weight. Dates are inclusive. Overlapping rows can be shown concurrently. October 9–13 has one user-supplied label, with no per-commit attribution. Through November 9, planning and review point to that same pair, and implementation and fixes point to GPT-5.6-Luna. Other unclassified observations from October 14 through November 10 are assigned to GPT-5.6-Luna. Explicit progress and commit labels take precedence. Counts represent distinct progress steps plus trailer-labeled commits with no linked step. The December 6 Kimi and December 15 Mythos observations are sourced from the reviews linked in Milestones. The supplied period has no observation count.

| Start | End | Family | Model | Attribution | Observations |
| --- | --- | --- | --- | --- | --- |
| 2026-10-09 | 2026-10-13 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Supplied |  |
| 2026-10-14 | 2026-11-10 | GPT | GPT-5.6-Luna | Inferred | 1348 |
| 2026-10-14 | 2026-10-14 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-17 | 2026-10-17 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-19 | 2026-10-19 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-21 | 2026-10-23 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 3 |
| 2026-10-30 | 2026-11-03 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 8 |
| 2026-11-05 | 2026-11-08 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 18 |
| 2026-11-10 | 2026-11-10 | Claude | Claude Opus 5.5 | Logged | 1 |
| 2026-11-13 | 2026-11-15 | Claude | Claude Opus 5.5 | Logged | 14 |
| 2026-11-17 | 2026-11-21 | Claude | Claude Opus 5.5 | Logged | 114 |
| 2026-11-23 | 2026-12-02 | Claude | Claude Opus 5.5 | Logged | 275 |
| 2026-12-08 | 2026-12-12 | Claude | Claude Opus 5.5 | Logged | 208 |
| 2026-12-15 | 2026-12-15 | Claude | Claude Opus 5.5 | Logged | 1 |
| 2026-12-18 | 2026-12-21 | Claude | Claude Opus 5.5 | Logged | 24 |
| 2026-11-11 | 2026-11-12 | GPT | GPT-6 | Logged | 70 |
| 2026-11-14 | 2026-11-15 | GPT | GPT-6 | Logged | 54 |
| 2026-11-21 | 2026-11-24 | GPT | GPT-6 | Logged | 62 |
| 2026-11-26 | 2026-11-29 | GPT | GPT-6 | Logged | 99 |
| 2026-12-01 | 2026-12-05 | GPT | GPT-6 | Logged | 330 |
| 2026-12-08 | 2026-12-09 | GPT | GPT-6 | Logged | 2 |
| 2026-12-11 | 2026-12-13 | GPT | GPT-6 | Logged | 148 |
| 2026-12-16 | 2026-12-21 | GPT | GPT-6 | Logged | 50 |
| 2026-11-12 | 2026-11-14 | GPT | GPT-6 (Codex) | Logged | 74 |
| 2026-11-17 | 2026-11-18 | GPT | GPT-6 (Codex) | Logged | 34 |
| 2026-12-10 | 2026-12-10 | GPT | GPT-6 (Codex) | Logged | 3 |
| 2026-12-12 | 2026-12-12 | GPT | GPT-6 (Codex) | Logged | 6 |
| 2026-11-12 | 2026-11-12 | GPT | GPT-6.1 (Codex) | Logged | 45 |
| 2026-11-12 | 2026-11-12 | GPT | GPT-6.1-sol | Logged | 2 |
| 2026-11-14 | 2026-11-17 | GPT | GPT-6.1-sol | Logged | 59 |
| 2026-11-17 | 2026-11-17 | Claude | Claude Sonnet 5.5 | Logged | 30 |
| 2026-11-23 | 2026-11-24 | Claude | Claude Sonnet 5.5 | Logged | 4 |
| 2026-12-06 | 2026-12-09 | Claude | Claude Sonnet 5.5 | Logged | 33 |
| 2026-12-13 | 2026-12-20 | Claude | Claude Sonnet 5.5 | Logged | 226 |
| 2026-11-30 | 2026-11-30 | GPT | GPT-6.2 | Logged | 10 |
| 2026-12-04 | 2026-12-04 | Unknown | Unknown | Unknown | 1 |
| 2026-12-06 | 2026-12-06 | Open-weight | Kimi-k3 | Review document | 1 |
| 2026-12-08 | 2026-12-09 | Open-weight | Kimi | Logged | 4 |
| 2026-12-12 | 2026-12-13 | Open-weight | Kimi | Logged | 98 |
| 2026-12-15 | 2026-12-15 | Claude | Claude Mythos 5.2 | Review document | 1 |
| 2026-12-16 | 2026-12-16 | Claude | Claude Mythos 5.2 | Logged | 1 |

## Daily model observations

| Date | Family | Model | Attribution | Observations |
| --- | --- | --- | --- | --- |
| 2026-10-14 | GPT | GPT-5.6-Luna | Inferred | 48 |
| 2026-10-14 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-15 | GPT | GPT-5.6-Luna | Inferred | 37 |
| 2026-10-16 | GPT | GPT-5.6-Luna | Inferred | 45 |
| 2026-10-17 | GPT | GPT-5.6-Luna | Inferred | 34 |
| 2026-10-17 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-18 | GPT | GPT-5.6-Luna | Inferred | 42 |
| 2026-10-19 | GPT | GPT-5.6-Luna | Inferred | 44 |
| 2026-10-19 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-20 | GPT | GPT-5.6-Luna | Inferred | 22 |
| 2026-10-21 | GPT | GPT-5.6-Luna | Inferred | 59 |
| 2026-10-21 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-22 | GPT | GPT-5.6-Luna | Inferred | 77 |
| 2026-10-22 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-23 | GPT | GPT-5.6-Luna | Inferred | 25 |
| 2026-10-23 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-24 | GPT | GPT-5.6-Luna | Inferred | 25 |
| 2026-10-25 | GPT | GPT-5.6-Luna | Inferred | 70 |
| 2026-10-26 | GPT | GPT-5.6-Luna | Inferred | 16 |
| 2026-10-27 | GPT | GPT-5.6-Luna | Inferred | 32 |
| 2026-10-28 | GPT | GPT-5.6-Luna | Inferred | 9 |
| 2026-10-29 | GPT | GPT-5.6-Luna | Inferred | 39 |
| 2026-10-30 | GPT | GPT-5.6-Luna | Inferred | 98 |
| 2026-10-30 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-10-31 | GPT | GPT-5.6-Luna | Inferred | 58 |
| 2026-10-31 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-11-01 | GPT | GPT-5.6-Luna | Inferred | 55 |
| 2026-11-01 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 1 |
| 2026-11-02 | GPT | GPT-5.6-Luna | Inferred | 69 |
| 2026-11-02 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 3 |
| 2026-11-03 | GPT | GPT-5.6-Luna | Inferred | 56 |
| 2026-11-03 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 2 |
| 2026-11-04 | GPT | GPT-5.6-Luna | Inferred | 43 |
| 2026-11-05 | GPT | GPT-5.6-Luna | Inferred | 39 |
| 2026-11-05 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 2 |
| 2026-11-06 | GPT | GPT-5.6-Luna | Inferred | 79 |
| 2026-11-06 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 12 |
| 2026-11-07 | GPT | GPT-5.6-Luna | Inferred | 110 |
| 2026-11-07 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 2 |
| 2026-11-08 | GPT | GPT-5.6-Luna | Inferred | 65 |
| 2026-11-08 | Claude + GPT | GPT-6-sol + Claude Opus 5.4 | Inferred | 2 |
| 2026-11-09 | GPT | GPT-5.6-Luna | Inferred | 31 |
| 2026-11-10 | Claude | Claude Opus 5.5 | Logged | 1 |
| 2026-11-10 | GPT | GPT-5.6-Luna | Inferred | 21 |
| 2026-11-11 | GPT | GPT-6 | Logged | 58 |
| 2026-11-12 | GPT | GPT-6 | Logged | 12 |
| 2026-11-12 | GPT | GPT-6 (Codex) | Logged | 10 |
| 2026-11-12 | GPT | GPT-6.1 (Codex) | Logged | 45 |
| 2026-11-12 | GPT | GPT-6.1-sol | Logged | 2 |
| 2026-11-13 | Claude | Claude Opus 5.5 | Logged | 2 |
| 2026-11-13 | GPT | GPT-6 (Codex) | Logged | 39 |
| 2026-11-14 | Claude | Claude Opus 5.5 | Logged | 10 |
| 2026-11-14 | GPT | GPT-6 | Logged | 16 |
| 2026-11-14 | GPT | GPT-6 (Codex) | Logged | 25 |
| 2026-11-14 | GPT | GPT-6.1-sol | Logged | 5 |
| 2026-11-15 | Claude | Claude Opus 5.5 | Logged | 2 |
| 2026-11-15 | GPT | GPT-6 | Logged | 38 |
| 2026-11-15 | GPT | GPT-6.1-sol | Logged | 7 |
| 2026-11-16 | GPT | GPT-6.1-sol | Logged | 4 |
| 2026-11-17 | Claude | Claude Opus 5.5 | Logged | 7 |
| 2026-11-17 | Claude | Claude Sonnet 5.5 | Logged | 30 |
| 2026-11-17 | GPT | GPT-6 (Codex) | Logged | 1 |
| 2026-11-17 | GPT | GPT-6.1-sol | Logged | 43 |
| 2026-11-18 | Claude | Claude Opus 5.5 | Logged | 33 |
| 2026-11-18 | GPT | GPT-6 (Codex) | Logged | 33 |
| 2026-11-19 | Claude | Claude Opus 5.5 | Logged | 22 |
| 2026-11-20 | Claude | Claude Opus 5.5 | Logged | 33 |
| 2026-11-21 | Claude | Claude Opus 5.5 | Logged | 19 |
| 2026-11-21 | GPT | GPT-6 | Logged | 45 |
| 2026-11-22 | GPT | GPT-6 | Logged | 13 |
| 2026-11-23 | Claude | Claude Opus 5.5 | Logged | 1 |
| 2026-11-23 | Claude | Claude Sonnet 5.5 | Logged | 1 |
| 2026-11-23 | GPT | GPT-6 | Logged | 2 |
| 2026-11-24 | Claude | Claude Opus 5.5 | Logged | 12 |
| 2026-11-24 | Claude | Claude Sonnet 5.5 | Logged | 3 |
| 2026-11-24 | GPT | GPT-6 | Logged | 2 |
| 2026-11-25 | Claude | Claude Opus 5.5 | Logged | 15 |
| 2026-11-26 | Claude | Claude Opus 5.5 | Logged | 9 |
| 2026-11-26 | GPT | GPT-6 | Logged | 17 |
| 2026-11-27 | Claude | Claude Opus 5.5 | Logged | 5 |
| 2026-11-27 | GPT | GPT-6 | Logged | 27 |
| 2026-11-28 | Claude | Claude Opus 5.5 | Logged | 19 |
| 2026-11-28 | GPT | GPT-6 | Logged | 26 |
| 2026-11-29 | Claude | Claude Opus 5.5 | Logged | 39 |
| 2026-11-29 | GPT | GPT-6 | Logged | 29 |
| 2026-11-30 | Claude | Claude Opus 5.5 | Logged | 75 |
| 2026-11-30 | GPT | GPT-6.2 | Logged | 10 |
| 2026-12-01 | Claude | Claude Opus 5.5 | Logged | 99 |
| 2026-12-01 | GPT | GPT-6 | Logged | 8 |
| 2026-12-02 | Claude | Claude Opus 5.5 | Logged | 1 |
| 2026-12-02 | GPT | GPT-6 | Logged | 1 |
| 2026-12-03 | GPT | GPT-6 | Logged | 87 |
| 2026-12-04 | GPT | GPT-6 | Logged | 104 |
| 2026-12-04 | Unknown | Unknown | Unknown | 1 |
| 2026-12-05 | GPT | GPT-6 | Logged | 130 |
| 2026-12-06 | Claude | Claude Sonnet 5.5 | Logged | 17 |
| 2026-12-06 | Open-weight | Kimi-k3 | Review document | 1 |
| 2026-12-07 | Claude | Claude Sonnet 5.5 | Logged | 5 |
| 2026-12-08 | Claude | Claude Opus 5.5 | Logged | 3 |
| 2026-12-08 | Claude | Claude Sonnet 5.5 | Logged | 9 |
| 2026-12-08 | GPT | GPT-6 | Logged | 1 |
| 2026-12-08 | Open-weight | Kimi | Logged | 2 |
| 2026-12-09 | Claude | Claude Opus 5.5 | Logged | 9 |
| 2026-12-09 | Claude | Claude Sonnet 5.5 | Logged | 2 |
| 2026-12-09 | GPT | GPT-6 | Logged | 1 |
| 2026-12-09 | Open-weight | Kimi | Logged | 2 |
| 2026-12-10 | Claude | Claude Opus 5.5 | Logged | 58 |
| 2026-12-10 | GPT | GPT-6 (Codex) | Logged | 3 |
| 2026-12-11 | Claude | Claude Opus 5.5 | Logged | 66 |
| 2026-12-11 | GPT | GPT-6 | Logged | 50 |
| 2026-12-12 | Claude | Claude Opus 5.5 | Logged | 72 |
| 2026-12-12 | GPT | GPT-6 | Logged | 52 |
| 2026-12-12 | GPT | GPT-6 (Codex) | Logged | 6 |
| 2026-12-12 | Open-weight | Kimi | Logged | 21 |
| 2026-12-13 | Claude | Claude Sonnet 5.5 | Logged | 53 |
| 2026-12-13 | GPT | GPT-6 | Logged | 46 |
| 2026-12-13 | Open-weight | Kimi | Logged | 77 |
| 2026-12-14 | Claude | Claude Sonnet 5.5 | Logged | 88 |
| 2026-12-15 | Claude | Claude Mythos 5.2 | Review document | 1 |
| 2026-12-15 | Claude | Claude Opus 5.5 | Logged | 1 |
| 2026-12-15 | Claude | Claude Sonnet 5.5 | Logged | 61 |
| 2026-12-16 | Claude | Claude Mythos 5.2 | Logged | 1 |
| 2026-12-16 | Claude | Claude Sonnet 5.5 | Logged | 8 |
| 2026-12-16 | GPT | GPT-6 | Logged | 13 |
| 2026-12-17 | Claude | Claude Sonnet 5.5 | Logged | 3 |
| 2026-12-17 | GPT | GPT-6 | Logged | 1 |
| 2026-12-18 | Claude | Claude Opus 5.5 | Logged | 9 |
| 2026-12-18 | Claude | Claude Sonnet 5.5 | Logged | 3 |
| 2026-12-18 | GPT | GPT-6 | Logged | 3 |
| 2026-12-19 | Claude | Claude Opus 5.5 | Logged | 5 |
| 2026-12-19 | Claude | Claude Sonnet 5.5 | Logged | 6 |
| 2026-12-19 | GPT | GPT-6 | Logged | 14 |
| 2026-12-20 | Claude | Claude Opus 5.5 | Logged | 8 |
| 2026-12-20 | Claude | Claude Sonnet 5.5 | Logged | 4 |
| 2026-12-20 | GPT | GPT-6 | Logged | 4 |
| 2026-12-21 | Claude | Claude Opus 5.5 | Logged | 2 |
| 2026-12-21 | GPT | GPT-6 | Logged | 15 |

## Model metadata conflicts

| Date | Step | Commit | Progress label | Commit label |
| --- | --- | --- | --- | --- |
| 2026-12-13 | 20261213-0700-basic-service-receive-results | 165f12cf4c66 | GPT-6 | Kimi |
| 2026-12-20 | 20261220-1841-v041-evidence-rollup | 0944c2273e58 | Claude Sonnet 5.5, GPT-6 | Claude Sonnet 5.5 |

## Provisional worktree entries

No additional worktree entries were included.

## Continuation checkpoint

From the repository root, run `python3 tools/extract-progress-analysis.py --previous docs/progress_analysis.md --output docs/progress_analysis.md --timeline docs/progress_timeline.html`. The previous checkpoint pins the progress blob and Git ancestry. Git commit totals update from the new range. The extractor streams the progress index again to account for amendments, late evidence, and links across the cutoff. An invalid checkpoint falls back to a full extraction. The snapshot pins HEAD before any report-only commit. Pass `--committed-only` for a report that excludes the provisional working-copy comparison.

```json
{
  "schema": 1,
  "head": "737e9ff85163c1bbc259362666971d935978fa16",
  "head_committer_time": "2026-12-21T10:26:37+01:00",
  "calendar_timezone": "Europe/Prague",
  "last_day": "2026-12-21",
  "progress": {
    "sha256": "8f52e79f76809414e6b1e7180227f013ad1866843e4977a0233de9b0bc9878d7",
    "bytes": 5813006,
    "lines": 52205,
    "blob": "2162ddca23372b2803928a572cbe679ae541522a",
    "last_record": {
      "date": "2026-12-21",
      "title": "foreign-sensitive-results",
      "step_id": "20261221-1026-foreign-sensitive-results",
      "line": 52198
    }
  },
  "release_tags": {
    "v0.1": {
      "date": "2026-11-05",
      "commit": "77cc73d35a54f4aa0701e8cba4138fce26a63aa4"
    },
    "v0.2": {
      "date": "2026-11-24",
      "commit": "03506787549a4a68e2355024512d3a8345a8f024"
    },
    "v0.3": {
      "date": "2026-11-29",
      "commit": "c6445d7dbae67b550454485da3bac4de20544c30"
    }
  },
  "commit_table_sha256": "f411abfa62ebb4099f3a197c8331454b074844c7e99cdf054069b5bfce95a5b1"
}
```
