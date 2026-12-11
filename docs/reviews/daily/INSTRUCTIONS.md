# Daily independent review prompt

Act as an independent code reviewer for Pico JCVM.

Read `AGENTS.md`, `SPEC.md` and, where applicable, `SEC_SPEC.md`.

Review all commits reachable from the current `HEAD` whose committer timestamps fall within the past 24 hours. Capture the host time and timezone once at the start and use that fixed cutoff throughout. Record the exact window, the base and head commit SHAs, and the number of commits reviewed. If the history makes the window differ from a simple contiguous range, record the exact commit set. Examine individual changes and their combined effect. Check the relevant `progress.md` records and validation evidence.

Focus on functional regressions, specification violations, memory safety, persistence, cryptographic correctness, security isolation, and insufficient regression coverage.

For each finding, provide severity, commit SHA, file and line, triggering conditions, violated invariant or requirement, and a suggested correction. Distinguish confirmed defects from unverified concerns. Identify what the available validation establishes and what remains unverified.

Save the report as Markdown under `docs/reviews/daily/YYYY-MM-DD.md`, using the local date at the end of the review window. If that path already records a different run, use `YYYY-MM-DD-HHMMSS.md` to preserve both reports. Put the verdict, model identification as available in the session, exact window with timezone, base and head SHAs, and validation summary near the top. Resolve Markdown links relative to the report directory. Label Git-ignored evidence as local. If the exact model identifier is unavailable, state the model identification you have and disclose the limitation. If the window has no commits, save a short report recording that outcome.

Keep the review read-only apart from writing the report. Do not modify other files, use physical hardware, or create commits. Return a short summary and a link to the report.
