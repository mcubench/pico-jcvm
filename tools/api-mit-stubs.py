#!/usr/bin/env python3
"""Turn Java Card API sources into clean MIT stubs (one-off migration tool).

For each given file:
- drop every block and javadoc comment (the Oracle API documentation text and
  this project's edits to it);
- drop every run of `//` comments whose joined text already appears in the
  reference snapshot (one joined comment run per line of the snapshot file,
  taken from the 2020 ANSSI import, which carried the Oracle header), and
  keep the project's later `//` comments;
- replace the header with an MIT notice.

Code tokens are not changed, so the compiled classes, CAP files and ROM mask
stay the same (check the ROM generation hash after a build).

Usage: api-mit-stubs.py --snapshot-comments FILE --header anssi|project
       [--javadoc-only] PATH...

--javadoc-only (used for the GlobalPlatform API sources, whose javadoc came
from the GlobalPlatform API documentation) removes only javadoc blocks.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HEADERS = {
    "anssi": (
        "/*\n"
        " * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)\n"
        " * Copyright (c) 2026 Petr Svenda\n"
        " * SPDX-License-Identifier: MIT\n"
        " *\n"
        " * Java Card API stub for the pico-jcvm ROM: declarations, constants and\n"
        " * this project's method bodies. See LICENSE.txt.\n"
        " */\n"
    ),
    "project": (
        "/*\n"
        " * Copyright (c) 2026 Petr Svenda\n"
        " * SPDX-License-Identifier: MIT\n"
        " *\n"
        " * Java Card API stub for the pico-jcvm ROM: declarations, constants and\n"
        " * this project's method bodies. See LICENSE.txt.\n"
        " */\n"
    ),
}


def comments(text: str):
    """Yield (start, end, kind) for every comment outside literals."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            quote = c
            i += 1
            while i < n and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            yield i, end, "line"
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("unterminated block comment")
            yield i, end + 2, "block"
            i = end + 2
        else:
            i += 1


def line_comment_text(comment: str) -> str:
    return " ".join(comment[2:].split())


def line_comment_groups(text: str):
    """Group `//` comments that continue on the following comment-only lines.

    Returns a list of (spans, joined text). Re-wrapped comments then compare
    equal to their unwrapped form in the snapshot.
    """
    groups: list[tuple[list[tuple[int, int]], str]] = []
    previous_line = -2
    for start, end, kind in comments(text):
        if kind != "line":
            previous_line = -2
            continue
        line = text.count("\n", 0, start)
        line_start = text.rfind("\n", 0, start) + 1
        alone = not text[line_start:start].strip()
        piece = line_comment_text(text[start:end])
        if groups and alone and line == previous_line + 1:
            spans, joined = groups[-1]
            spans.append((start, end))
            groups[-1] = (spans, (joined + " " + piece).strip())
        else:
            groups.append(([(start, end)], piece))
        previous_line = line
    return groups


def convert(text: str, snapshot: list[str], header: str,
            javadoc_only: bool = False) -> str:
    removed: list[tuple[int, int]] = []
    for start, end, kind in comments(text):
        if kind == "block" and (not javadoc_only or
                                text.startswith("/**", start)):
            removed.append((start, end))
    for spans, joined in line_comment_groups(text):
        if joined and any(joined in old for old in snapshot):
            removed.extend(spans)
    removed.sort()
    # Keep the newlines of a removed comment so line numbers still match the
    # original text below.
    out, last = [], 0
    for start, end in removed:
        out.append(text[last:start])
        out.append("\n" * text.count("\n", start, end))
        last = end
    out.append(text[last:])
    body = "".join(out)
    lines = [line.rstrip() for line in body.split("\n")]
    original = text.split("\n")
    # Drop lines that only held a removed comment; keep blank lines that were
    # blank before, collapsed to one.
    kept: list[str] = []
    for index, line in enumerate(lines):
        if not line and index < len(original) and original[index].strip():
            continue
        kept.append(line)
    collapsed: list[str] = []
    for line in kept:
        if not line and collapsed and not collapsed[-1]:
            continue
        collapsed.append(line)
    while collapsed and not collapsed[0]:
        collapsed.pop(0)
    while collapsed and not collapsed[-1]:
        collapsed.pop()
    # A blank line straight after an opening brace or before a closing one is
    # left over from a removed comment.
    tidy: list[str] = []
    for index, line in enumerate(collapsed):
        if not line and tidy and tidy[-1].endswith("{"):
            continue
        if (not line and index + 1 < len(collapsed)
                and collapsed[index + 1].strip().startswith("}")):
            continue
        tidy.append(line)
    return header + "\n" + "\n".join(tidy) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--snapshot-comments", type=Path, required=True)
    parser.add_argument("--header", choices=sorted(HEADERS), required=True)
    parser.add_argument("--javadoc-only", action="store_true",
                        help="remove only /** */ blocks; keep /* */ comments")
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args()
    snapshot = [line for line in args.snapshot_comments.read_text().split("\n") if line]
    for path in args.paths:
        text = path.read_text()
        path.write_text(convert(text, snapshot, HEADERS[args.header],
                                args.javadoc_only))
    print(f"API_MIT_STUBS:PASS files={len(args.paths)} header={args.header}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
