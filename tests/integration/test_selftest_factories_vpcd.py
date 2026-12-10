#!/usr/bin/env python3
"""DR-09-KAT: a failed boot KAT disables its family at every factory.

For each forced CHOUPI_SELFTEST_FAIL_MASK the PC VM (built with
CHOUPI_ENABLE_TEST_HOOKS) must answer the probe's INS 0x32 factory cases with
CryptoException.NO_SUCH_ALGORITHM (0x43) for the disabled family and succeed
(0x01) for every other case, including the DES control.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPLET_AID = "A00000015100020101"
AES, SHA256, RNG, RSA, EC = 1, 2, 4, 8, 16
# Probe selector -> families its factory (or key generation) depends on.
CASES = {
    0: ("Cipher AES-CBC", AES),
    1: ("Signature AES-MAC", AES),
    2: ("MessageDigest SHA-256", SHA256),
    3: ("Signature HMAC-SHA-256", SHA256),
    4: ("RandomData secure", RNG),
    5: ("Cipher RSA-PKCS1", RSA),
    6: ("Signature ECDSA-SHA-256", EC | SHA256),
    7: ("KeyAgreement EC DH plain", EC),
    8: ("Signature RSA-SHA-256-PKCS1", RSA | SHA256),
    9: ("Cipher DES-CBC control", 0),
    10: ("KeyPair EC P-256 genKeyPair", EC | RNG),
}


def run(mask: int) -> int:
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = ROOT / f"artifacts/logs/selftest-factories-mask{mask:02x}-{timestamp}.log"
    command = [
        sys.executable, str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--emulator", str(ROOT / "build/choupi-pc/choupi"),
        "--memory", str(ROOT / "build/tests/jcalgtest/algtest-v184-current-empty-flash.bin"),
        "--cap-code", str(ROOT / "build/symm-crypto-probe/load-code.bin"),
        "--rom-mask", str(ROOT / "build/choupi-pc/flash"),
        "--applet-aid", APPLET_AID, "--package-id", "56", "--passes", "1",
        "--connect-timeout", "300", "--apdu-timeout", "600",
        "--flash-copy", str(ROOT / "build/symm-crypto-probe/flash-vpcd-selftest.bin"),
        "--log", str(log),
    ]
    for selector, (_, families) in CASES.items():
        expected = 0x43 if families & mask else 0x01
        command.extend(("--apdu", bytes((0x80, 0x32, selector, 0, 0)).hex(),
                        "--expect-apdu-response", bytes((expected, 0x90, 0x00)).hex()))
    env = dict(os.environ, CHOUPI_SELFTEST_FAIL_MASK=str(mask))
    completed = subprocess.run(command, cwd=ROOT, env=env, check=False)
    status = "PASS" if completed.returncode == 0 else "FAIL"
    print(f"TEST:{status} selftest_factories_mask_{mask:02x} log={log}")
    return completed.returncode


def run_scp03(mask: int) -> int:
    """The SCP03 card challenge uses the checked generator (review #11/C):
    INITIALIZE UPDATE succeeds normally and is refused (6A86) after a failed
    RNG health check."""
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = ROOT / f"artifacts/logs/selftest-scp03-mask{mask:02x}-{timestamp}.log"
    command = [
        sys.executable, str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--emulator", str(ROOT / "build/choupi-pc/choupi"),
        "--memory", str(ROOT / "build/tests/jcalgtest/algtest-v184-current-empty-flash.bin"),
        "--cap-code", str(ROOT / "build/symm-crypto-probe/load-code.bin"),
        "--rom-mask", str(ROOT / "build/choupi-pc/flash"),
        "--applet-aid", APPLET_AID, "--package-id", "56", "--passes", "1",
        "--connect-timeout", "300", "--apdu-timeout", "600",
        "--flash-copy", str(ROOT / "build/symm-crypto-probe/flash-vpcd-selftest.bin"),
        "--log", str(log),
        "--apdu", "00A4040008A000000151000000", "--expect-apdu-status", "9000",
        "--apdu", "8050000008010203040506070800",
        "--expect-apdu-status", "6A86" if mask & RNG else "9000",
    ]
    env = dict(os.environ, CHOUPI_SELFTEST_FAIL_MASK=str(mask))
    completed = subprocess.run(command, cwd=ROOT, env=env, check=False)
    status = "PASS" if completed.returncode == 0 else "FAIL"
    print(f"TEST:{status} selftest_scp03_challenge_mask_{mask:02x} log={log}")
    return completed.returncode


def main() -> int:
    masks = (0, AES, SHA256, RNG, RSA, EC)
    results = [run(mask) for mask in masks]
    results += [run_scp03(mask) for mask in (0, RNG)]
    failures = sum(1 for result in results if result != 0)
    print(f"TEST:SUMMARY pass={len(results) - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
