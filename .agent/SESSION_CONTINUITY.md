# Session continuity

After the required instructions and SPEC, read [HANDOFF](HANDOFF.md) for
substantial work. Use [TODO](../TODO.md) for priorities and assignments,
[QKB](QKB.md) for reusable recovery, and [TOOLCHAIN](TOOLCHAIN.md) for setup.
Keep owner-dependent work in [EXT_REQUESTS](EXT_REQUESTS.md) with a unique ID,
timestamp, artifacts, steps and expected return. Prune fulfilled or obsolete
requests. Archive material dispositions and preserve unresolved scope.

Search the evidence log with `rg -n -F '<task ID, Step-Id, or commit>' progress.md`
and read the matching records. The dated archives preserve superseded notes.

Re-read the handoff immediately before editing. Overwrite it with last observed
board state, active runs, blockers and next steps, within 60 lines. List live
PC/SC runs under `## Active PC/SC runs`, or `- none`; PC/SC runners refuse
or skip unless that section is exactly `- none`, apart from an entry carrying
`run=$PICO_JCVM_PCSC_OWN_RUN` (the caller's own listed run). Record
durable tasks in TODO and completed work in progress. Verify the pinned OS and
Java Card SDK submodules are populated before a full build.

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
