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
CUSTOM_WRAPPERS = (
    "test-sio-cross-aid-physical",
    "test-cap-malformed-physical",
    "test-same-cap-library-static-physical",
    "run-ectester-physical",
    "measure-orphan-sweep-physical",
    "measure-branch-rescan-physical",
)
IDENTITY_WRAPPERS = (
    "test-same-cap-transients-physical",
    "test-same-cap-siblings-physical",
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


def check_sio_cleanup_order() -> int:
    text = (ROOT / "tools/test-sio-cross-aid-physical").read_text()
    check("local cleanup_aids=(" in text,
          "SIO cleanup has no mode-specific deletion order")
    start = text.index("    local cleanup_aids=(")
    end = text.index('for aid in "${cleanup_aids[@]}"', start)
    branch = text[start:end]
    expected = {
        "0": "00301 003 00402 00401 004 002",
        "1": "00402 00401 004 00301 003 002",
    }
    for mode, order in expected.items():
        result = subprocess.run(["bash", "-c", f'''
SIO_CROSS_AID_DUPX_TEST={mode}
cleanup_order() {{
{branch}
printf '%s\\n' "${{cleanup_aids[@]}}" | sed 's/A000000151000//g' | paste -sd' ' -
}}
cleanup_order
'''], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=os.environ.copy())
        check(result.returncode == 0 and result.stdout.strip() == order,
              f"SIO cleanup order for dup_x mode {mode}: {result.stdout}")
    return len(expected)


def check_sio_post_delete_matcher() -> None:
    text = (ROOT / "tools/test-sio-cross-aid-physical").read_text()
    anchor = "GPPro list after service DELETE failed"
    start = text.index("\n", text.index(anchor)) + 1
    end = text.index("timeout --signal=TERM", start)
    branch = text[start:end]
    result = subprocess.run(["bash", "-c", f'''
source "{ROOT / "tools/common.sh"}"
grep() {{ return 2; }}
gp_match_listing() {{ return 2; }}
gp_list=/dev/null
{branch}
printf 'ACCEPTED\\n'
'''], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=os.environ.copy())
    check(result.returncode != 0 and "ACCEPTED" not in result.stdout,
          f"post-DELETE matcher failure accepted absence:\n{result.stdout}")


def check_cap_malformed_generation() -> int:
    text = (ROOT / "tools/test-cap-malformed-physical").read_text()
    generator = 'python3 - "${build_dir}"'
    start = text.index(generator) if generator in text else text.index("mapfile -t images")
    branch = text[start:text.index("# Positive control", start)]
    for mode in ("fail", "partial"):
        with TemporaryDirectory(dir=ROOT / "build") as tmp:
            result = subprocess.run(["bash", "-c", f'''
set -euo pipefail
build_dir={tmp!r}
die() {{ printf '%s\\n' "$*"; exit 1; }}
python3() {{
  local input
  input="$(cat)"
  if [[ "$input" == *"for name in names:"* && "{mode}" == fail ]]; then
    printf 'image-%s\\n' {{1..36}}
  else
    printf 'image-1\\n'
  fi
  [[ "{mode}" == partial ]]
}}
{branch}
printf 'ACCEPTED\\n'
'''], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    env=os.environ.copy())
            check(result.returncode != 0 and "ACCEPTED" not in result.stdout,
                  f"malformed CAP generator {mode} accepted incomplete coverage:\n{result.stdout}")
    return 2


def check_cap_malformed_cleanup() -> int:
    text = (ROOT / "tools/test-cap-malformed-physical").read_text()
    start = text.index('if timeout 45 "${gp[@]}" --list > "${build_dir}/list-final.txt"')
    branch = text[start:text.index("if (( status == 0 )); then", start)]
    for mode, accepted in (("present", False), ("error", False), ("absent", True)):
        with TemporaryDirectory(dir=ROOT / "build") as tmp:
            result = subprocess.run(["bash", "-c", f'''
set -uo pipefail
source "{ROOT / "tools/common.sh"}"
build_dir={tmp!r}
package_aid=4A43416C6754657374
status=0
gp=()
timeout() {{
  if [[ "{mode}" == present ]]; then
    printf 'PKG: %s\\n' "${{package_aid}}"
  else
    printf 'ISD: A000000151000000\\n'
  fi
}}
if [[ "{mode}" == error ]]; then gp_match_listing() {{ return 2; }}; fi
{branch}
if (( status == 0 )); then printf 'ACCEPTED\\n'; fi
exit "${{status}}"
'''], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    env=os.environ.copy())
            check((result.returncode == 0) == accepted and
                  ("ACCEPTED" in result.stdout) == accepted,
                  f"malformed CAP final cleanup {mode}: {result.stdout}")
    return 3


def main() -> int:
    for name in WRAPPERS:
        text = (ROOT / "tools" / name).read_text()
        check("gp_require_absent" in text, f"{name}: unchecked initial listing")
        check("gp_cleanup_check" in text, f"{name}: unchecked final listing")
    for name in CUSTOM_WRAPPERS:
        text = (ROOT / "tools" / name).read_text()
        check("gp_match_listing" in text, f"{name}: registry matcher errors can fail open")
    for name in IDENTITY_WRAPPERS:
        text = (ROOT / "tools" / name).read_text()
        check("physical_identity" in text, f"{name}: unbound physical artifact identity")
    sio = (ROOT / "tools/test-sio-cross-aid-physical").read_text()
    check('if [[ "${reader_name}" != "Virtual PCD 00 00" ]]; then' in sio,
          "maintained SIO VPCD caller still requires physical identity")
    check_sio_post_delete_matcher()
    extra_checks = (check_sio_cleanup_order() +
                    check_cap_malformed_generation() + check_cap_malformed_cleanup())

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
    result = helper("absent", 'gp_match_listing "[" "${gp_listing}"; printf "status=%s\\n" "$?"')
    check(result.returncode == 0 and "status=2" in result.stdout,
          f"raw registry matcher did not preserve status 2:\n{result.stdout}")
    print(f"TEST:SUMMARY pass={len(WRAPPERS) + len(CUSTOM_WRAPPERS) + len(IDENTITY_WRAPPERS) + 12 + extra_checks + check_install_budget()} fail=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
