#!/usr/bin/env python3
"""Generate the timeline handoff from a pinned Git revision and progress.md."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from zoneinfo import ZoneInfo


ROOT = Path(__file__).resolve().parents[1]
ZONE = ZoneInfo("Europe/Prague")
SCHEMA = 1
EARLY_END = "2026-10-13"
LOGGED_START = "2026-11-10"
PAIR = "GPT-6-sol + Claude Opus 5.4"
LUNA = "GPT-5.6-Luna"
CATEGORIES = ("Implementation", "Fix", "Debugging", "Testing", "Documentation", "Maintenance")
HEADING = re.compile(r"^#{1,3} (20\d\d-\d\d-\d\d) (.+)$")
FIELD = re.compile(r"^- ([\w/-]+):\s*(.*)")
MINUTES = re.compile(r"(?<![\w.-])(\d+)\s*(?:min(?:ute)?s?)(?:\s+active work)?[.)]*$", re.I)
BARE_MINUTES = re.compile(r"(?<!\S)(\d{1,3})[.)]*$")
ARCHIVE = re.compile(
    r"(?i)(?:^record\b.*\bcommit\b|\bcommit reference$|^(?:backfill|record|add|link)\b.*\bcommit (?:hash|reference)\b)"
)
NO_DURATION = re.compile(r"(?i)duration (?:not measured|unmeasured)|minutes not (?:captured|logged)|actual runtime")
MODEL = re.compile(
    r"(?i)\b(?:(?:claude[ -]+)?(?:opus|sonnet|haiku|mythos)[ -]+\d+[.-]\d+|"
    r"gpt-?(\d+(?:\.\d+)?)(?:[- ]\(?(sol|astra|luna|codex))?|kimi(?:[- ]k\d+(?:\.\d+)?)?)\b"
)
SIMULATOR = re.compile(r"(?i)\bvpcd\b|\bjcardsim\b|\bsimulator\b|\b(?:host|pc) emulat(?:or|ion)\b")
PHYSICAL = re.compile(
    r"(?i)\bCYCLE:(?:PASS|FAIL)\b|\bchoupi_runtime\b|\bphysical\b|"
    r"\b(?:hardware|real)[ -](?:token|test|probe|pico|run|cycle)\b|"
    r"\b(?:on|via) (?:an? |the )?(?:physical |real )?(?:Pico 2|hardware|token)\b|"
    r"\b(?:tools/)?(?:cycle choupi|test-[\w-]+-(?:pcsc|physical)|test-pico-powerup)\b"
)
OUTCOME = re.compile(
    r"(?i)\b(?:TEST|CYCLE|VPCD):(?:PASS|FAIL)\b|\b(?:passed|failed|timed out|"
    r"completed|reproduced|returned|reported|succeeded|finished|aborted|observed|"
    r"verified|exercised)\b|\b(?:pass|fail)\b(?![- ])"
)
NO_EXECUTION = re.compile(
    r"(?i)\b(?:skipp?ed|not run|not rerun|no new|no physical|no hardware|no vpcd|"
    r"no simulator|no emulat|no tests?|could not (?:run|start)|unavailable|"
    r"previously|prior run|previous run|historical|archived|existing evidence|same cases|"
    r"only builds?|build[- ]only|compile[- ]only)\b"
)
BUILD = re.compile(r"(?i)\b(?:build(?:-(?:pc|arm))?|compil(?:e|ed|ation)|cmake)\b")
TEST_ACTION = re.compile(
    r"(?i)\b(?:test|probe|campaign|cycle|regression|matrix|smoke|ran|run|case|cases|"
    r"apdu|readers?|reconnect|sweep|assertions?|bench(?:mark)?)\b"
)
WINDOWS = re.compile(r"(?i)\bwindows\b")
WINDOWS_EVENTS = (
    ("2026-10-24", "Staged", "First symmetric and asymmetric Windows bundles", "Prepare symmetric-only Windows test package", ""),
    ("2026-11-03", "Partial", "Reader activation and GPPro APDU exchange on Windows", "Update Windows acceptance from GPPro evidence", "c6a38d4"),
    ("2026-11-21", "Staged", "v0.2-rc1 max_crypto external test candidate", "Release candidate v0.2-rc1", "v0.2-rc1"),
    ("2026-11-26", "Partial", "Returned jc32 PQC support and performance evidence", "", "87c2b44f"),
    ("2026-11-29", "Verified", "Exact v0.3 normal image Windows campaign", "Accept the v0.3 normal Windows return", "11f88847"),
    ("2026-12-05", "Verified", "Focused DELETE, reconnect retry, and scoped jc32 PQC", "Verify the Windows focused DELETE and reconnect return", "1e0395b6 dbd661aa 5a13c1e2"),
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True)


def local_day(value):
    return datetime.fromisoformat(value).astimezone(ZONE).date().isoformat()


@dataclass(frozen=True)
class Commit:
    sha: str
    day: str
    subject: str
    step: str
    model: str


@dataclass
class Record:
    day: str
    title: str
    line: int
    fields: dict = field(default_factory=dict)

    @property
    def step(self):
        raw = self.fields.get("step-id", self.fields.get("step/experiment", ""))
        match = re.match(r"`([^`]+)`|([\w-]+)", raw)
        return (match[1] or match[2]) if match else ""

    @property
    def commit_refs(self):
        return re.findall(r"(?<![\w-])[0-9a-f]{7,40}(?!\w)", self.fields.get("commit", ""))

    @property
    def signature(self):
        return self.day, self.title, tuple(self.fields.items())

    @property
    def is_reference(self):
        return self.step.endswith("-reference") or bool(ARCHIVE.search(self.title.lstrip("— ")))


def read_progress(stream):
    digest = sha256()
    rows = []
    size = lines = 0
    current = key = None
    for lines, raw in enumerate(stream, 1):
        digest.update(raw)
        size += len(raw)
        line = raw.decode("utf-8").rstrip("\r\n")
        heading = HEADING.fullmatch(line)
        if heading:
            current = Record(*heading.groups(), lines)
            rows.append(current)
            key = None
        elif current and (match := FIELD.match(line)):
            key, value = match.groups()
            key = key.lower()
            current.fields[key] = value
        elif current and key and line.startswith(("  ", "\t")):
            current.fields[key] += "\n" + line.strip()

    return rows, {"sha256": digest.hexdigest(), "bytes": size, "lines": lines}


def committed_progress(revision):
    with subprocess.Popen(["git", "show", f"{revision}:progress.md"], cwd=ROOT, stdout=subprocess.PIPE) as process:
        result = read_progress(process.stdout)
    if process.returncode:
        raise RuntimeError(f"Unable to read progress.md at {revision}")
    return result


def commits(revision):
    fmt = "%H%x1f%aI%x1f%s%x1f%(trailers:key=Step-Id,valueonly)%x1f%(trailers:key=Agent-Model,valueonly)%x1e"
    result = []
    for line in git("log", f"--format={fmt}", revision).split("\x1e"):
        if line.strip():
            sha, stamp, subject, step, model = line.strip("\n").split("\x1f")
            result.append(Commit(sha, local_day(stamp), subject, step.strip().strip("`"), model.strip()))
    return result


def changed_paths(revision):
    paths = {}
    for block in git("log", "--name-only", "-z", "--format=%x00%H", revision).split("\x00"):
        if re.fullmatch(r"[a-f0-9]{40}", block):
            current = paths[block] = []
        elif block:
            current.append(block.lstrip("\n"))
    return paths


def category(subject, paths):
    lower = subject.lower()
    prefixes = {
        "feat": "Implementation", "pqc": "Implementation", "fix": "Fix", "perf": "Fix",
        "debug": "Debugging", "test": "Testing", "docs": "Documentation", "document": "Documentation",
        "todo": "Documentation", "qkb": "Documentation", "agents": "Documentation",
        "build": "Maintenance", "chore": "Maintenance", "tidy": "Maintenance",
    }
    prefix = re.match(r"^([a-z]+)(?:\([^)]+\))?!?:", lower)
    if prefix and prefix[1] in prefixes:
        return prefixes[prefix[1]]
    docs = all(path.endswith((".md", ".rst", ".adoc")) or path.startswith("docs/") for path in paths)
    tests = any(path.startswith("tests/") or path.startswith("tools/test-") for path in paths)
    runtime = any(path.startswith(("choupi/src/", "choupi/include/")) for path in paths)
    if re.match(r"^(?:review|diagnose|debug|triage|investigate|analy[sz]e|trace|isolate|reproduce|profile)\b", lower):
        return "Debugging"
    if re.match(r"^(?:test|verify|validate|exercise|rerun|confirm|stress|benchmark|measure|run)\b", lower):
        return "Testing"
    if re.match(r"^(?:fix|correct|repair|restore|prevent|reject|guard|avoid|handle|bound|fail closed)\b", lower) and (not paths or not docs):
        return "Fix"
    if re.match(r"^(?:record|document|describe|note|explain)\b", lower) or (paths and docs):
        return "Documentation"
    if tests and not runtime:
        return "Testing"
    if runtime or re.match(r"^(?:implement|add|enable|support|integrate|introduce|extend|port|wire)\b", lower):
        return "Implementation"
    return "Maintenance"


def duration(record):
    if NO_DURATION.search(record.title):
        return None
    if match := MINUTES.search(record.title):
        return int(match[1])
    # Bare counts are historical shorthand on records with a timing field and a
    # nonnumeric title ending before the count. Keep identifiers like Pico 2 intact.
    if record.day >= "2026-10-29" and record.fields.get("when"):
        match = BARE_MINUTES.search(record.title)
        if match and not re.search(
            r"(?i)\b(?:pico|version|option|mode|case|part|phase|stage)\s*$",
            record.title[:match.start()].rstrip(),
        ):
            return int(match[1])
    return None


def normalize_models(value):
    value = value.strip()
    # The first backtick value is the recording model. Parentheticals can cite
    # other reviewers. Consecutive quoted names explicitly credit multiple models.
    if value.startswith("`"):
        quoted = re.match(r"`[^`]+`(?:,\s*`[^`]+`)*", value)
        if quoted:
            value = quoted[0]
    models = set()
    for match in MODEL.finditer(value):
        raw = match[0].lower()
        if raw.startswith("gpt"):
            suffix = (match[2] or "").lower()
            model = f"GPT-{match[1]}"
            if suffix == "codex":
                model += " (Codex)"
            elif suffix:
                model += "-" + ("Luna" if suffix == "luna" else suffix)
            models.add(model)
        elif raw.startswith("kimi"):
            models.add(raw.capitalize().replace(" ", "-"))
        else:
            name, major, minor = re.split(r"[- .]+", raw)[-3:]
            models.add(f"Claude {name.title()} {major}.{minor}")
    return models


def validation_environments(record):
    environments = set()
    for clause in re.split(r"\n|;|(?<=[.!?])\s+(?=[A-Z`])", record.fields.get("validation", "")):
        if not OUTCOME.search(clause) or NO_EXECUTION.search(clause):
            continue
        if BUILD.search(clause) and not TEST_ACTION.search(clause) and not re.search(r"(?i)\b(?:CYCLE|TEST|VPCD):", clause):
            continue
        if SIMULATOR.search(clause):
            environments.add("Simulator")
        if PHYSICAL.search(clause) and not WINDOWS.search(clause):
            environments.add("Physical")
    return environments


def linked_records(records, history):
    by_step = {c.step: c for c in reversed(history) if c.step}
    by_sha = {c.sha: c for c in history}
    for size in {len(ref) for r in records for ref in r.commit_refs if len(ref) < 40}:
        prefixes = defaultdict(list)
        for commit in history:
            prefixes[commit.sha[:size]].append(commit)
        by_sha.update({prefix: matches[0] for prefix, matches in prefixes.items() if len(matches) == 1})
    by_old_step = defaultdict(list)
    for record in records:
        if record.is_reference and record.step.endswith("-reference"):
            by_old_step[record.step.removesuffix("-reference")].extend(record.commit_refs)

    seen = set()
    for index, record in enumerate(records):
        if record.is_reference:
            continue
        linked = by_step.get(record.step)
        if not linked:
            refs = record.commit_refs or by_old_step.get(record.step, ())
            if not refs and index + 1 < len(records):
                next_record = records[index + 1]
                referenced_next = re.search(r"(?i)follow(?:ing|-up)|next", record.fields.get("commit", ""))
                if referenced_next and next_record.is_reference and next_record.day == record.day:
                    refs = next_record.commit_refs
            linked = next((by_sha[ref] for ref in refs if ref in by_sha), None)
        identity = record.step or (linked.sha if linked else (record.day, record.title))
        if identity in seen:
            continue
        seen.add(identity)
        yield record, linked


def inferred_models(record, linked):
    title = record.title.lstrip("— ").lower()
    planning = re.search(r"\b(?:plan(?:ning)?|checklist|design|review|roadmap)\b", title)
    planning = planning or re.match(r"^(?:scope|specify|outline|prioritize)\b", title)
    implementation = re.match(
        r"^(?:implement|fix|add|repair|correct|enable|persist|bind|refactor|move|"
        r"restore|reject|integrate|extend|port|guard|bound|prevent|fail closed)\b", title
    )
    if planning and not (implementation and re.search(r"\b(?:and|then) (?:implement|fix|add)\b", title)):
        return {PAIR}
    if planning:
        return {PAIR, LUNA}
    if implementation or (linked and category(linked.subject, ()) in {"Implementation", "Fix"}):
        return {LUNA}
    return {LUNA}


def progress_metrics(records, history):
    daily = defaultdict(Counter)
    observations = Counter()
    conflicts = []
    represented = set()
    for record, linked in linked_records(records, history):
        row = daily[record.day]
        row["Records"] += 1
        minutes = duration(record)
        if minutes is None:
            row["Missing minutes"] += 1
        else:
            row["Timed records"] += 1
            row["Minutes"] += minutes
        row.update(validation_environments(record))
        if record.day <= EARLY_END:
            continue
        if linked:
            represented.add(linked.sha)
        log_models = normalize_models(record.fields.get("model", ""))
        trailer_models = normalize_models(linked.model) if linked else set()
        if log_models and trailer_models and log_models != trailer_models:
            conflicts.append((record.day, record.step or record.title, linked.sha[:12],
                              ", ".join(sorted(log_models)), ", ".join(sorted(trailer_models))))
        if trailer_models or log_models:
            models, source = trailer_models or log_models, "Logged"
        elif record.day < LOGGED_START:
            models, source = inferred_models(record, linked), "Inferred"
        elif record.day == LOGGED_START:
            models, source = {LUNA}, "Inferred"
        else:
            models, source = {"Unknown"}, "Unknown"
        for model in models:
            observations[record.day, model, source if model != "Unknown" else "Unknown"] += 1

    for commit in history:
        if commit.sha in represented or commit.day <= EARLY_END:
            continue
        for model in normalize_models(commit.model):
            observations[commit.day, model, "Logged"] += 1
    return daily, observations, conflicts


def table(headers, rows):
    def cells(row):
        return "| " + " | ".join(str(cell).replace("|", "&#124;") for cell in row) + " |"

    return "\n".join([cells(headers), cells("---" for _ in headers), *(cells(row) for row in rows)])


COMMIT_COLUMNS = ("Date", "Month start", "Total", *CATEGORIES)
PROGRESS_COLUMNS = ("Date", "Records", "Timed records", "Missing minutes", "Minutes", "Simulator", "Physical")


def previous_commit_counts(path, head):
    try:
        prior = path.read_text()
        match = re.search(r"^\x60\x60\x60json\n(.*?)\n\x60\x60\x60$", prior, re.M | re.S)
        checkpoint = json.loads(match[1])
        old = checkpoint["head"]
        if checkpoint["schema"] != SCHEMA or not re.fullmatch(r"[a-f0-9]{40}", old):
            return None, {}
        git("merge-base", "--is-ancestor", old, head)
        if git("rev-parse", f"{old}:progress.md").strip() != checkpoint["progress"]["blob"]:
            return None, {}
        daily = defaultdict(Counter)
        section = prior.split("## Daily commits\n", 1)[1].split("\n## ", 1)[0]
        commit_table = section[section.index("| Date |"):].strip()
        if sha256(commit_table.encode()).hexdigest() != checkpoint["commit_table_sha256"]:
            return None, {}
        for line in commit_table.splitlines():
            if not re.match(r"^\| \d{4}-\d{2}-\d{2} \|", line):
                continue
            day, _, total, *counts = (cell.strip() for cell in line.strip("|").split("|"))
            values = [int(value) for value in counts]
            if len(values) != len(CATEGORIES) or min(values) < 0 or int(total) != sum(values) or day in daily:
                return None, {}
            daily[day].update(dict(zip(CATEGORIES, values)))
        if sum(sum(counts.values()) for counts in daily.values()) != int(git("rev-list", "--count", old)):
            return None, {}
        return old, daily
    except (OSError, KeyError, ValueError, TypeError, IndexError, subprocess.CalledProcessError):
        return None, {}


def model_family(model):
    if model == PAIR:
        return "Claude + GPT"
    if model.startswith("Kimi"):
        return "Open-weight"
    return model.split()[0].split("-")[0]


def model_periods(observations, first):
    yield first, EARLY_END, "Claude + GPT", PAIR, "Supplied", ""
    seen = defaultdict(list)
    for (day, model, source), count in sorted(observations.items()):
        seen[model, source].append((day, count))
    for (model, source), entries in sorted(seen.items(), key=lambda item: (item[1][0][0], *item[0])):
        start, previous = entries[0][0], None
        total = 0
        for day, count in entries:
            if previous and date.fromisoformat(day) - date.fromisoformat(previous) != timedelta(days=1):
                yield start, previous, model_family(model), model, source, total
                start, total = day, 0
            previous = day
            total += count
        yield start, previous, model_family(model), model, source, total


def ref_at(head, ref):
    sha = git("rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    git("merge-base", "--is-ancestor", sha, head)
    return sha


def record_link(records, day, title):
    row = next((r for r in records if r.day == day and r.title.lstrip("— ").startswith(title)), None)
    if row:
        label = row.step or f"progress.md line {row.line}"
        return f"[`{label}`](../progress.md#L{row.line})"
    return ""


def events(head, records, first, tags):
    days = {tag: data["date"] for tag, data in tags.items()}
    security_review = "[Kimi review](review_kimi_20261205.md), [Mythos 5.2 review](reviews/review_rt_mythos5.2_20261215.md), [aggregation](review_claude_kimi_glm53_aggregated_20261206.md), `95cbbe21`"
    milestones = (
        (first, days["v0.1"], "Initial functional implementation", f"`v0.1` · `{tags['v0.1']['commit'][:12]}`"),
        (days["v0.1"], days["v0.2"], "Improved stability and garbage collection", f"`v0.2` · `{tags['v0.2']['commit'][:12]}` · [release notes](../RELEASE_NOTES_v0.2.md)"),
        ("2026-11-24", days["v0.3"], "PQC cryptography and Java Card 3.2 preview", f"`46e8316a` (backend), `85342a92` (specification), `v0.3` · `{tags['v0.3']['commit'][:12]}` · [release notes](../RELEASE_NOTES_v0.3.md)"),
        ("2026-11-30", "2026-12-05", "Post-v0.3 security review and regression testing",
         "`a0fcc8ee` (card locking), `aed227a8` (cipher keys), `db8f2d1b` (transaction recovery), `74ffed7d` (key ownership)"),
        ("2026-12-06", "", "Security-focused review (kimi-k3 and Mythos 5.2) and fixes", security_review),
    )
    for ref in ("46e8316a", "85342a92", "95cbbe21"):
        ref_at(head, ref)

    windows = []
    for day, status, label, title, refs in WINDOWS_EVENTS:
        links = [f"`{ref_at(head, ref)[:12]}`" for ref in refs.split()]
        if title:
            if link := record_link(records, day, title):
                links.insert(0, link)
        if not links:
            raise ValueError(f"No Windows evidence found for {day}: {label}")
        windows.append((day, status, label, ", ".join(links)))
    return milestones, windows


def build_report(head, previous, include_worktree):
    history = commits(head)
    records, source = committed_progress(head)
    source["blob"] = git("rev-parse", f"{head}:progress.md").strip()
    tail = records[-1]
    source["last_record"] = {"date": tail.day, "title": tail.title, "step_id": tail.step, "line": tail.line}
    timestamp = git("show", "-s", "--format=%cI", head).strip()

    old, daily_commits = previous_commit_counts(previous, head) if previous else (None, {})
    if not old:
        daily_commits = defaultdict(Counter)
    revision = f"{old}..{head}" if old else head
    paths = changed_paths(revision)
    for commit in history:
        if commit.sha in paths:
            daily_commits[commit.day][category(commit.subject, paths[commit.sha])] += 1
    assert sum(sum(row.values()) for row in daily_commits.values()) == len(history)

    # Read the full progress metadata index to detect edits anywhere and resolve
    # references crossing the checkpoint. Git daily totals are merged from the delta.
    daily_progress, observations, conflicts = progress_metrics(records, history)
    observations["2026-12-06", "Kimi-k3", "Review document"] += 1
    observations["2026-12-15", "Claude Mythos 5.2", "Review document"] += 1
    first = min((*daily_commits, *daily_progress))
    last = max((*daily_commits, *daily_progress, local_day(timestamp)))
    days = [(date.fromisoformat(first) + timedelta(days=offset)).isoformat()
            for offset in range((date.fromisoformat(last) - date.fromisoformat(first)).days + 1)]
    tags = {}
    for tag in ("v0.1", "v0.2", "v0.3"):
        tags[tag] = {
            "date": local_day(git("for-each-ref", "--format=%(creatordate:iso-strict)", f"refs/tags/{tag}").strip()),
            "commit": ref_at(head, tag),
        }
    milestones, windows = events(head, records, first, tags)

    checkpoint = {
        "schema": SCHEMA, "head": head, "head_committer_time": timestamp,
        "calendar_timezone": ZONE.key, "last_day": last, "progress": source, "release_tags": tags,
    }
    provisional = []
    if include_worktree:
        with (ROOT / "progress.md").open("rb") as stream:
            local, fingerprint = read_progress(stream)
        if fingerprint != {key: source[key] for key in fingerprint}:
            checkpoint["provisional_progress"] = fingerprint
            for status, other, baseline in (("Added or edited", local, records), ("Removed or superseded", records, local)):
                remaining = Counter(r.signature for r in baseline)
                for record in other:
                    if remaining[record.signature]:
                        remaining[record.signature] -= 1
                        continue
                    minutes = duration(record)
                    provisional.append((record.day, status, record.step or record.title,
                                        ", ".join(sorted(normalize_models(record.fields.get("model", "")))), minutes if minutes is not None else ""))

    commit_rows = [(day, "yes" if day.endswith("-01") else "", sum(daily_commits[day].values()),
                    *(daily_commits[day][kind] for kind in CATEGORIES)) for day in days]
    commit_table = table(COMMIT_COLUMNS, commit_rows)
    checkpoint["commit_table_sha256"] = sha256(commit_table.encode()).hexdigest()
    progress_rows = []
    for day in days:
        row = daily_progress[day]
        progress_rows.append((day, row["Records"], row["Timed records"], row["Missing minutes"],
                              row["Minutes"] if row["Timed records"] else "", row["Simulator"], row["Physical"]))
    timed = sum(row["Timed records"] for row in daily_progress.values())
    unknown_minutes = sum(row["Missing minutes"] for row in daily_progress.values())
    sim = sum(row["Simulator"] for row in daily_progress.values())
    physical = sum(row["Physical"] for row in daily_progress.values())

    commit_totals = Counter()
    for counts in daily_commits.values():
        commit_totals.update(counts)
    mix = ", ".join(f"{commit_totals[kind]:,} {kind.lower()}" for kind in CATEGORIES)

    return "\n\n".join([
        "# Pico 2 JCVM development progress",
        f"**{first} to {last} · {len(days)} calendar days · {len(history):,} Git commits.**\n\n"
        f"Commit mix by primary category is {mix}. The progress log contains {timed:,} unique task records with recorded minutes and "
        f"{unknown_minutes:,} with no usable duration. The validation log identifies "
        f"{sim:,} simulator and {physical:,} local physical-token test records. "
        "A record can appear in both testing totals.",
        "## Milestones",
        "Draw arrows from start to end. An empty end date denotes an ongoing phase. "
        "Use the cutoff as its visible endpoint. Release dates come from the tags. "
        "November 24 contains both the v0.2 release and the start of PQC development.",
        table(("Start", "End", "Milestone", "Repository evidence"), milestones),
        "## External Windows testing",
        "Use a separate annotation lane. The status applies to the named scope. Dates reflect "
        "the recorded evidence or bundle preparation when the execution date is unavailable.",
        table(("Date", "Status", "Event", "Repository evidence"), windows),
        "## Daily commits",
        "Stack the six categories and use Total in the tooltip. Use Month start for dashed month separators. "
        "Dates use Git author timestamps in Europe/Prague. Each reachable commit contributes once. "
        "Classification uses conventional prefixes, subject wording, and changed paths. "
        "Evidence backfill and documentation commits count here.",
        commit_table,
        "## Daily work and local testing",
        "Dates use the progress heading. Minutes sum recorded task durations, including historical bare-minute "
        "shorthand on dated records with a timing field. A blank Minutes cell means no recorded duration. "
        "A zero means an explicit recorded zero. Timing gaps, ranges, and test-runtime-only entries contribute no minutes. "
        "Summed task effort can overlap. Records counts distinct steps after excluding reference-only backfills. "
        "Simulator and Physical count validation records with evidence of a test execution, including failed runs. "
        "These counts are conservative text classifications. They can miss evidence written in an unusual format. "
        "Windows events appear in their own table.",
        table(PROGRESS_COLUMNS, progress_rows),
        "## Model periods",
        "Use one lane for the shared Claude + GPT label and separate version lanes within Claude, GPT, and "
        "Open-weight. Dates are inclusive. Overlapping rows can be shown concurrently. "
        "October 9–13 has one user-supplied label, with no per-commit attribution. Through November 9, planning and "
        "review point to that same pair, and implementation and fixes point to GPT-5.6-Luna. "
        "Other unclassified observations from October 14 through November 10 are assigned to GPT-5.6-Luna. "
        "Explicit progress and commit labels take precedence. Counts represent distinct progress steps plus "
        "trailer-labeled commits with no linked step. The December 6 Kimi and December 15 Mythos observations are "
        "sourced from the reviews linked in Milestones. The supplied period has no observation count.",
        table(("Start", "End", "Family", "Model", "Attribution", "Observations"), model_periods(observations, first)),
        "## Daily model observations",
        table(("Date", "Family", "Model", "Attribution", "Observations"),
              ((day, model_family(model), model, source, count)
               for (day, model, source), count in sorted(observations.items()))),
        "## Model metadata conflicts",
        table(("Date", "Step", "Commit", "Progress label", "Commit label"), conflicts) if conflicts else "None found.",
        "## Provisional worktree entries",
        ("The working copy differs from the committed snapshot. These entries are outside the daily totals."
         if provisional else "No additional worktree entries were included."),
        *([table(("Date", "Worktree change", "Step", "Recorded model", "Minutes"), provisional)] if provisional else []),
        "## Continuation checkpoint",
        "From the repository root, run `python3 tools/extract-progress-analysis.py --previous docs/progress_analysis.md --output docs/progress_analysis.md --timeline docs/progress_timeline.html`. "
        "The previous checkpoint pins the progress blob and Git ancestry. Git commit totals update from the new range. "
        "The extractor streams the progress index again to account for amendments, late evidence, and links across the cutoff. "
        "An invalid checkpoint falls back to a full extraction. The snapshot pins HEAD before any report-only commit. "
        "Pass `--committed-only` for a report that excludes the provisional working-copy comparison.",
        "```json\n" + json.dumps(checkpoint, ensure_ascii=False, indent=2) + "\n```",
    ]) + "\n"


def main():
    assert normalize_models("GPT-6 (Codex), GPT-6.1-Codex") == {"GPT-6 (Codex)", "GPT-6.1 (Codex)"}
    assert normalize_models("Kimi, kimi-k3") == {"Kimi", "Kimi-k3"}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, help="Reuse a previous report checkpoint and commit totals")
    parser.add_argument("--output", type=Path, help="Write Markdown to this path instead of stdout")
    parser.add_argument("--timeline", type=Path, help="Refresh the embedded report in an existing timeline HTML file")
    parser.add_argument("--revision", default="HEAD", help="Pin the report to this Git revision")
    parser.add_argument("--committed-only", action="store_true", help="Skip provisional working-copy records")
    args = parser.parse_args()
    head = git("rev-parse", "--verify", f"{args.revision}^{{commit}}").strip()
    report = build_report(head, args.previous, not args.committed_only and args.revision == "HEAD")
    if args.timeline:
        html = args.timeline.read_text(encoding="utf-8")
        before, marker, rest = html.partition('<script type="text/plain" id="embedded-report">')
        _, end, after = rest.partition("</script>")
        if not marker or not end or "</script" in report.lower():
            parser.error("Cannot safely replace the embedded timeline report")
        args.timeline.write_text(before + marker + "\n" + report + end + after, encoding="utf-8")
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report, end="")


if __name__ == "__main__":
    main()
