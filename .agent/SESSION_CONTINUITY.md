# Session continuity

For substantial work, read [HANDOFF](HANDOFF.md) after AGENTS and SPEC.
Use [TODO](../TODO.md) for assignments and [RELEASE_PLAN](../RELEASE_PLAN.md)
for active v0.4 scope and priority.
Keep owner-dependent work in [EXT_REQUESTS](EXT_REQUESTS.md) with a unique ID,
timestamp, artifacts, steps and expected return. Prune fulfilled or obsolete
requests. Archive material dispositions and preserve unresolved scope.

Find evidence with `rg -n -F '<task ID, Step-Id, or commit>' progress.md`.
Read matching records and check later decisions before archiving a task.

Re-read the handoff immediately before editing. Overwrite it with last observed
board state, active runs, blockers and next steps, within 60 lines. List live
PC/SC runs under `## Active PC/SC runs`, or `- none`; PC/SC runners refuse
or skip unless that section is exactly `- none`, apart from an entry carrying
`run=$PICO_JCVM_PCSC_OWN_RUN` (the caller's own listed run). Record
durable tasks in TODO and completed work in progress. Verify the external SDK kits and capmap-free
are populated before a full build (see [source layout](../choupi/SOURCES.md)).

## Progress record

Validate each coherent step, append its evidence and create one scoped
commit. Use the same unique `YYYYMMDD-HHMM-short-slug` Step-Id in both and
include the `Agent-Model` commit trailer. Never amend, backfill a hash, or
commit a status-only restatement.

Each `progress.md` record should be structured as:

```markdown
## YYYY-MM-DD <short step title> <total minutes of actual work>

- Step-Id: `<YYYYMMDD-HHMM-short-slug>` (same value as the commit trailer)
- Task: `<TODO identifier, e.g. MEM-01 T7, if applicable>`
- When: '<start date + time>' - '<end date + time>'
- Model: `<name of the model you are, e.g., gpt6-funny>`
- Change: <what changed and why>
- Validation: <commands/tests/hardware checks run and whether they passed>
- Result: <key measured or observed outcome; include failures or limitations>
- Decision: <what this establishes and the next action, if any>
- Artifacts/logs: `<paths, hashes, or none>`
```

Older records use `Commit: <SHA>` lines and separate backfill commits. Those are
historical; do not convert or "fix" them.

For new review harness and evidence commits, run
`./tools/check-step-metadata <commit>` after committing and before pushing.
Omit the commit to check `HEAD`.

Include exact measurements, important runtime output, hashes, or archived log
paths when they materially explain how the step worked. State explicitly when a
metric was not measured or a validation was intentionally skipped.

The Step metadata workflow checks each new non-merge commit on pushes and
pull requests. For a newly published branch it compares with the default
branch. Include claims with substantive work in the same commit.
