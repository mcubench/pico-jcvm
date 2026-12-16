# Repository Cleanup and Context Consolidation

Analyze the current repository structure and documentation after the recent development iterations. The goal is to improve repository organization, reduce documentation redundancy, and minimize unnecessary context consumption by development agents.

## 1. Repository audit

- Review the repository structure, Markdown files, agent instructions, and project documentation.
- Inspect `.agent/`, `TODO.md`, `FIXES.md`, and other relevant files.
- Identify redundant, outdated, obsolete, misplaced, or conflicting information.
- Identify temporary files and development artifacts that are no longer needed.
- Check for references and dependencies between documentation files.

## 2. Documentation consolidation

- Move Markdown files into appropriate locations according to their purpose.
- Merge overlapping documentation where appropriate (e.g., `FIXES.md` into `TODO.md`).
- Establish a clear documentation hierarchy and a single source of truth for each topic.
- Avoid unnecessary documentation fragmentation and duplication.
- Update affected internal references and relative links.

## 3. Agent context optimization

- Review and compact existing agent instructions, rules, workflows, and supporting files.
- Remove redundant instructions and outdated assumptions.
- Preserve essential architectural knowledge, technical constraints, coding conventions, and development procedures.
- Separate persistent project knowledge from temporary development context.
- Ensure compatibility with existing agent tooling and instruction discovery mechanisms.
- Reduce token consumption without compromising agent effectiveness.

## 4. Task management and archival

- Review existing tasks against the current implementation and available Git history.
- Distinguish completed, partially completed, pending, obsolete, and unverified tasks.
- Archive completed tasks and historical development notes.
- Consolidate remaining actionable tasks into `TODO.md` or another established canonical location.
- Preserve unresolved issues, known limitations, technical debt, and relevant historical decisions.
- Do not classify tasks as completed without sufficient evidence.

## 5. Cleanup principles

- Prefer consolidation and simplification over introducing new files or organizational complexity.
- Preserve important technical knowledge, architectural decisions, and lessons learned.
- Do not modify application source code, tests, build configurations, or runtime behavior as part of this cleanup.
- Respect existing uncommitted changes.
- Avoid speculative changes and unnecessary rewriting.
- Make the cleanup repeatable for future development iterations.

## 6. Prepare a cleanup plan for approval

Before making any changes, provide:

- Assessment of the current repository organization.
- Identified problems and redundancies.
- Proposed target directory and documentation structure.
- File-by-file action plan: **KEEP, COMPACT, MERGE, MOVE, ARCHIVE, DELETE**, or **CREATE**.
- Rationale for each proposed change.
- Estimated impact on agent context size.
- Potential risks, dependencies, and items requiring clarification.
- Proposed post-cleanup validation checks.

**Operate in read-only mode during the analysis. Do not modify, move, delete, archive, or commit any files until I explicitly approve the cleanup plan.**

After approval, execute only the agreed changes, validate repository consistency, and provide a concise summary of the cleanup.