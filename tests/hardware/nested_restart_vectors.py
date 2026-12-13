#!/usr/bin/env python3
"""Vectors for the stages of tests/redteam/review-20261207b-native-sio/run-nested.py
that restart the card (RV-20261106-02). Prints label<TAB>command<TAB>response lines;
a line "#RESTART" asks the wrapper to restart the firmware before the next line.
Expectations are copied from run-nested.py, not re-derived."""
ISD_SELECT = ("00A4040008A000000151000000", "6F0A8408A0000001510000009000")
CLIENT_SELECT = ("00A4040009A00000015700000101", "9000")
out = []


def command(label, ins, wanted, p1=0):
    out.append((label, f"80{ins:02X}{p1:02X}0000", wanted))


def deselect_reselect(stage):
    out.append((f"{stage}-deselect", ISD_SELECT[0], ISD_SELECT[1]))
    out.append((f"{stage}-reselect", CLIENT_SELECT[0], CLIENT_SELECT[1]))


def restart():
    out.append(("#RESTART", "", ""))


def root_stage(label, abort_ins, commit_ins, root, kind, aborted):
    stage = f"root-{label}-{'abort' if aborted else 'commit'}"
    command(stage, abort_ins if aborted else commit_ins, "53019000" if aborted else "53109000")
    command(f"{stage}-last-stage", 0x48, "58059000")
    command(f"{stage}-gc-replacements", 0x47, "57479000")
    held = "54019000" if aborted else "54009000"
    if root != 3:
        command(f"{stage}-root-after-gc", 0x40, held, root)
    command(f"{stage}-client-root-after-gc", 0x41, "55019000")
    if kind == 2:
        command(f"{stage}-child-after-gc", 0x40, held, 4)
    deselect_reselect(stage)
    if root != 3:
        command(f"{stage}-root-after-deselect", 0x40, held, root)
    command(f"{stage}-client-root-after-deselect", 0x41, "55019000")
    if kind == 2:
        command(f"{stage}-child-after-deselect", 0x40, held, 4)
    restart()
    held_after = (not aborted) and root in (1, 2)
    if root != 3:
        command(f"{stage}-root-after-restart", 0x40, "54009000" if held_after else "54019000", root)
    command(f"{stage}-client-root-after-restart", 0x41, "55019000")
    if kind == 2:
        command(f"{stage}-child-after-restart", 0x40, "54019000", 4)
    if held_after:
        sole = f"{stage}-sole-server-root"
        command(f"{sole}-drop-client-root", 0x4A, "544A9000")
        command(f"{sole}-gc-replacements", 0x47, "57479000")
        command(f"{sole}-root-after-gc", 0x40, "54009000", root)
        if kind == 2:
            command(f"{sole}-child-after-gc", 0x40, "54009000", 4)
        command(f"{sole}-client-root-cleared", 0x41, "55009000")
        deselect_reselect(sole)
        command(f"{sole}-root-after-deselect", 0x40, "54009000", root)
        if kind == 2:
            command(f"{sole}-child-after-deselect", 0x40, "54009000", 4)
        restart()
        command(f"{sole}-root-after-restart", 0x40, "54009000" if root in (1, 2) else "54019000", root)
        if kind == 2:
            command(f"{sole}-child-after-restart", 0x40, "54019000", 4)
    command(f"root-{label}-clear", 0x3F, "543F9000")


def caught_copy(aborted):
    stage = f"caught-copy-{'abort' if aborted else 'commit'}"
    command(stage, 0x3C if aborted else 0x3D, "56019000" if aborted else "56109000")
    command(f"{stage}-gc-replacements", 0x47, "57479000")
    held = "54019000" if aborted else "54009000"
    command(f"{stage}-after-gc", 0x46, held)
    deselect_reselect(stage)
    command(f"{stage}-after-deselect", 0x46, held)
    restart()
    command(f"{stage}-after-restart", 0x46, "54019000")
    command("clear-caught-copy", 0x3F, "543F9000")


root_stage("persistent-field", 0x32, 0x33, 1, 0, False)
root_stage("persistent-array", 0x34, 0x35, 2, 0, True)
root_stage("indirect-graph", 0x3A, 0x3B, 0, 2, False)
caught_copy(False)
restart()
command("cold-cached-iso-abort", 0x43, "57119000")
command("normal-immediately-after-cold-cached-iso-abort", 0x00, "22009000")
command("cold-cached-iso-abort-gc-replacements", 0x47, "57479000")
command("cold-cached-iso-client-root-after-gc", 0x41, "55019000")
command("normal-after-cold-cached-iso-abort", 0x00, "22009000")
for row in out:
    print("\t".join(row))
