#!/usr/bin/env python3
"""DR-12-TEST-ORACLES: tools/check-ectester-results accepts only nonempty
reports whose non-SUCCESS results are in the suite baseline."""
import subprocess
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
checker = repo / "tools/check-ectester-results"


def report(*results):
    tests = "".join(f"<test><desc>{d}</desc><result><value>{v}</value></result></test>"
                    for v, d in results)
    return f"<testSuite><tests>{tests}</tests></testSuite>"


def run(xml, baseline):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "r.xml").write_text(xml)
        (Path(tmp) / "b.tsv").write_text(baseline)
        return subprocess.run([sys.executable, checker, f"{tmp}/r.xml", "default",
                               f"{tmp}/b.tsv"], capture_output=True).returncode


known = "default\tFAILURE\tNo support for 163b ALG_EC_F2M.\n"
cases = {
    "all_success_passes": (run(report(("SUCCESS", "a")), "") == 0),
    "known_failure_passes": (run(report(("SUCCESS", "a"),
                                        ("FAILURE", "No support for 163b ALG_EC_F2M.")), known) == 0),
    "unknown_failure_fails": (run(report(("FAILURE", "b")), known) == 1),
    "other_suite_baseline_does_not_apply": (
        run(report(("FAILURE", "b")), "signature\tFAILURE\tb\n") == 1),
    "empty_report_fails": (run(report(), known) == 1),
    "unreadable_report_fails": (run("<broken", known) == 1),
}
for name, ok in cases.items():
    print(f"TEST:{'PASS' if ok else 'FAIL'} {name}")
failed = sum(not ok for ok in cases.values())
print(f"TEST:SUMMARY pass={len(cases) - failed} fail={failed}")
sys.exit(1 if failed else 0)
