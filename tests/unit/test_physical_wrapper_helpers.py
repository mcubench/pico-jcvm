#!/usr/bin/env python3
"""Fail-closed GP registry checks for physical-test wrappers."""

from pathlib import Path
import os
import subprocess

ROOT = Path(__file__).resolve().parents[2]
WRAPPERS = (
    "test-cap-upgrade-physical",
    "test-cipher-factories-physical",
    "test-hmac-physical",
    "test-install-budget-physical",
    "test-persistent-boolean-physical",
    "test-sio-activity-physical",
    "test-install-after-large-package-physical",
    "test-failed-select-memory-physical",
    "test-gp-get-data-pagination-physical",
)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def helper(mode: str, command: str) -> subprocess.CompletedProcess[str]:
    script = f'''
source "{ROOT / "tools/common.sh"}"
log=/dev/null
gp() {{
  [[ "${{1:-}}" == --list ]] || return 99
  case "{mode}" in
    fail) printf 'PKG: A000000151000006 \\n'; return 1 ;;
    present) printf 'PKG: A000000151000006 \\n'; return 0 ;;
    absent) printf 'ISD: A000000151000000\\n'; return 0 ;;
  esac
}}
{command}
'''
    return subprocess.run(["bash", "-c", script], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env=os.environ.copy())


def main() -> int:
    for name in WRAPPERS:
        text = (ROOT / "tools" / name).read_text()
        check("gp_require_absent" in text, f"{name}: unchecked initial listing")
        check("gp_cleanup_check" in text, f"{name}: unchecked final listing")

    raw = (ROOT / "tests/hardware/RawLoadCodeProbe.java").read_text()
    check("allPackageAIDs().contains" in raw and
          raw.count("if (owned[0]) gp.deleteAID") == 2,
          "RawLoadCodeProbe can delete without proving initial absence")

    result = helper("fail", 'gp_require_absent "PKG: A000000151000006 "')
    check(result.returncode != 0 and "initial GPPro list failed" in result.stdout,
          f"initial failure accepted:\n{result.stdout}")
    result = helper("present", 'gp_require_absent "PKG: A000000151000006 "')
    check(result.returncode != 0 and "refusing to replace" in result.stdout,
          f"pre-existing package accepted:\n{result.stdout}")
    result = helper("absent", 'gp_require_absent "PKG: A000000151000006 "')
    check(result.returncode == 0, f"initial absence refused:\n{result.stdout}")

    result = helper("fail", 'gp_cleanup_check TEST "PKG: A000000151000006 "')
    check(result.returncode != 0 and "TEST:CLEANUP_FAIL" in result.stdout and
          "TEST:CLEANUP_PASS" not in result.stdout,
          f"final failure reported success:\n{result.stdout}")
    result = helper("present", 'gp_cleanup_check TEST "PKG: A000000151000006 "')
    check(result.returncode != 0 and "TEST:CLEANUP_FAIL" in result.stdout,
          f"remaining package reported clean:\n{result.stdout}")
    result = helper("absent", 'gp_cleanup_check TEST "PKG: A000000151000006 "')
    check(result.returncode == 0 and "TEST:CLEANUP_PASS" in result.stdout,
          f"clean final listing refused:\n{result.stdout}")
    print(f"TEST:SUMMARY pass={len(WRAPPERS) + 7} fail=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
