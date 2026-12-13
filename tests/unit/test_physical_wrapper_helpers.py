#!/usr/bin/env python3
"""Fail-closed GP registry checks for physical-test wrappers."""

from pathlib import Path
import os
import subprocess
from tempfile import TemporaryDirectory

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


def check_install_budget() -> int:
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        tools = root / "tools"
        tools.mkdir()
        (root / "build/execution-budget-fixture").mkdir(parents=True)
        wrapper = tools / "test-install-budget-physical"
        wrapper.write_bytes((ROOT / "tools" / wrapper.name).read_bytes())
        builder = tools / "build-execution-budget-fixture"
        builder.write_text("#!/bin/sh\nexit 0\n")
        builder.chmod(0o755)
        (tools / "common.sh").write_text(r'''
repo_root="$(dirname "$0")/.."
die() { echo "$*"; exit 1; }
require_host_usb_access() { :; }
require_command() { :; }
physical_identity() { :; }
gp_require_absent() { :; }
gp_cleanup_check() { :; }
date() {
  case "$1" in
    +%s%N)
      if [[ -f "${build}/install-spin.log" ]]; then
        echo "$((MOCK_MS * 1000000))"
      else
        echo 0
      fi ;;
    *) echo mocked ;;
  esac
}
timeout() {
  case " $* " in
    *" --params 01 "*)
      echo "INSTALL [for install and make selectable] failed: 0x${MOCK_SW}"
      return 1 ;;
    *" ApduTimer "*)
      echo 'APDU:RESULT label=SELECT round=0 sw=9000 elapsed_ms=1'
      echo 'APDU:RESULT label=READ round=0 sw=9000 data=000000 elapsed_ms=1' ;;
  esac
}
''')
        env_script = tools / "env"
        env_script.write_bytes(builder.read_bytes())
        env_script.chmod(0o755)
        cases = (("6A80", 5449, True), ("6A80", 200, False),
                 ("6985", 5449, False), ("6A80", 10001, False))
        for sw, elapsed, accepted in cases:
            (root / "build/execution-budget-fixture/install-spin.log").unlink(missing_ok=True)
            result = subprocess.run(
                ["bash", str(wrapper), "mock reader"], text=True, capture_output=True,
                env=dict(os.environ, MOCK_SW=sw, MOCK_MS=str(elapsed)), timeout=5,
            )
            expected = "INSTALL_BUDGET:PASS" if accepted else "expected INSTALL 6A80"
            check((result.returncode == 0) == accepted and expected in result.stdout,
                  f"INSTALL {sw} after {elapsed} ms: {result}")
        return len(cases)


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
    result = helper("absent", 'gp_require_absent "["')
    check(result.returncode != 0 and "registry pattern match failed" in result.stdout,
          f"initial matcher failure accepted:\n{result.stdout}")
    result = helper("absent", 'gp_cleanup_check TEST "["')
    check(result.returncode != 0 and "TEST:CLEANUP_FAIL" in result.stdout and
          "TEST:CLEANUP_PASS" not in result.stdout,
          f"final matcher failure reported success:\n{result.stdout}")
    print(f"TEST:SUMMARY pass={len(WRAPPERS) + 9 + check_install_budget()} fail=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
