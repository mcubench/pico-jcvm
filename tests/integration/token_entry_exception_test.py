#!/usr/bin/env python3
"""CAPIN-12 C12-07: an exception on the token-entry path must not terminate.

`runtime(package, class, method)` starts the VM at an exported static method.
Naming a class and method that no export holds throws inside `Interpretor::run()`,
which is noexcept, so before the fix the process aborted. The test hook
`--test-token-entry` calls it once. Needs CHOUPI_ENABLE_TEST_HOOKS=ON
tools/build-pc --profile max_crypto.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    emulator = ROOT / "build/choupi-pc/choupi"
    rom_mask = ROOT / "build/choupi-pc/flash"
    for required in (emulator, rom_mask):
        if not required.is_file():
            print(f"TEST:FAIL missing PC build artifact {required}")
            return 1
    with tempfile.TemporaryDirectory() as scratch:
        memory = Path(scratch) / "memory.bin"
        memory.write_bytes(b"")
        result = subprocess.run(
            [str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
             "--rom-mask", str(rom_mask), "--test-token-entry", "1", "250", "250"],
            cwd=ROOT, capture_output=True, timeout=120, check=False)
    log = result.stderr.decode("utf-8", errors="replace")
    status = [line for line in log.splitlines() if "TEST_TOKEN_ENTRY" in line]
    print(f"TEST:TRACE returncode={result.returncode} {status}")
    ok = result.returncode == 0 and any("status=6F00" in line for line in status)
    print(f"TEST:{'PASS' if ok else 'FAIL'} a missing token entry returns 6F00 "
          "instead of terminating the process")
    print(f"TEST:SUMMARY fail={0 if ok else 1}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
