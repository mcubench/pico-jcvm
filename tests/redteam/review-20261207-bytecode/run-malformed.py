#!/usr/bin/env python3
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "build/review-20261207-bytecode"
sys.path.insert(0, str(ROOT / "tests/integration"))
import cap_malformed_vpcd_test as malformed
malformed.ROOT = BASE
CASES = (
    "impdep1", "truncated-sipush", "branch-outside-method",
    "itableswitch-into-operand", "slookupswitch-into-operand",
    "ilookupswitch-into-operand", "switch-into-operand",
    "exception-handler-target-into-operand", "exception-handler-range-into-operand",
    "exception-handler-range-out-of-bounds", "exception-handler-range-start-out-of-bounds",
)
# Fixed bound: eleven named CAPs, one 120-second runner bound each, stop on first mismatch.
failures = 0
for index, case in enumerate(CASES):
    cap = malformed.build_malformed_load_code(case)
    memory = BASE / f"malformed-{case}-memory.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    emulator_log = ROOT / f"artifacts/logs/review-20261207-bytecode-malformed-{case}-emulator.log"
    command = [sys.executable, "-I", "-B", str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
               "--repo", str(ROOT), "--emulator", str(BASE / "pc-current/choupi"),
               "--rom-mask", str(BASE / "pc-current/flash"), "--memory", str(memory),
               "--flash-copy", str(BASE / f"malformed-{case}-flash.bin"), "--cap-code", str(cap),
               "--log", str(emulator_log), "--passes", "1", "--connect-timeout", "30", "--apdu-timeout", "20"]
    load_rejected = case in malformed.G4_LOAD_REJECTIONS
    if not load_rejected:
        command += ["--expect-select-status", "9000", "--apdu", "B0E1000000",
                    "--expect-apdu-response", "6F00", "--apdu", "00A4040000",
                    "--expect-apdu-response", "6F0A8408A0000001510000009000",
                    "--apdu", "80CA006600", "--expect-apdu-response",
                    "6618731606072A864886FC6B01640B06092A864886FC6B0403609000"]
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=120, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    text = emulator_log.read_text(errors="replace") + "\n" + result.stdout
    if load_rejected:
        ok = result.returncode != 0 and "ERROR: PC CAP LOAD data rejected" in text and "ERROR: PC applet INSTALL failed" not in text
        registry = re.search(r"VPCD:CAP_REGISTRY_SAVED packages=(\d+)", text)
        ok = ok and (registry is None or int(registry.group(1)) == 0)
        detail = f"expected_load_rejection=1 runner_exit={result.returncode} rejected={int('ERROR: PC CAP LOAD data rejected' in text)}"
    else:
        ok = result.returncode == 0 and "TEST:SUMMARY" in result.stdout
        detail = f"expected_runtime_control=1 runner_exit={result.returncode}"
    print(f"MALFORMED_RAW case={case} sha256={__import__('hashlib').sha256(cap.read_bytes()).hexdigest()} {detail} ok={int(ok)}", flush=True)
    if not ok:
        print(result.stdout[-3000:], flush=True)
        failures += 1
        break
print(f"MALFORMED:SUMMARY cases_attempted={index + 1} failures={failures} bound_per_case_s=120", flush=True)
raise SystemExit(1 if failures else 0)
