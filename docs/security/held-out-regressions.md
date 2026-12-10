# Held-out adversarial regressions (SP-REVIEWER-REGRESSIONS)

Proposal for validation-plan Step 17. Nothing is set up yet: no separate
repository or CI job exists, and creating one needs the user (repository
access and, for CI, the open GitHub Actions decision).

## Today

All adversarial evidence lives in this repository, readable by the
implementing agent: `tests/redteam/` campaign sources,
`tools/test-review-regressions` (red list empty since
`df75d088`), and the default suites the fixed cases moved
into. An implementing agent can see every test it is judged by.

## Proposed split

| Role | Owns | Access to held-out set |
| --- | --- | --- |
| Implementing agent | Firmware, public suites, fixes | None: cannot read or run it |
| Reviewer agent or user | Held-out cases, verdicts, ledger fix status | Read and write |
| Runner | Executes held-out cases against a named commit and UF2 hash | Read, on a separate host account or checkout |

- Storage: a private repository owned by the user, not a submodule here (a
  submodule reference would expose its path and revision to the agent).
- Contents: CAP fixtures, APDU scripts and expected outcomes for the
  reviewed finding classes (firewall/SIO, type confusion, malformed CAP,
  transaction abort, GP state), plus variant cases from each confirmed
  finding.
- Each run records the reviewed commit, UF2 hash, profile and token, and
  writes only a pass/fail count per finding class back here (in
  `progress.md` and as a ledger evidence line by the reviewer), never the
  case content.
- Refresh after every confirmed finding, with variant analysis.

## Needs the user

Filed as `HELD-OUT-REGRESSIONS-20261210`: create or designate the private
repository, decide who runs it (reviewer agent account or the user), and
whether a CI job runs it.
