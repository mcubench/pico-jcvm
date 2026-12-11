#!/usr/bin/env python3
"""DR-09-KAT: a failed boot KAT disables its family at every factory.

For each forced CHOUPI_SELFTEST_FAIL_MASK the PC VM (built with
CHOUPI_ENABLE_TEST_HOOKS) must answer the probe's INS 0x32 factory cases with
CryptoException.NO_SUCH_ALGORITHM (0x43) for the disabled family and succeed
(0x01) for every other case, including the DES control.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPLET_AID = "A00000015100020101"
JC305_VERSION_RESPONSE = (b"1.8.5_jc305" + b"\x90\x00").hex()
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

# INS 75 is the support probe used by the upstream JCAlgTest client.
SUPPORT_CASES = (
    (0x11, 0x0D, AES),     # Cipher ALG_AES_BLOCK_128_CBC_NOPAD
    (0x15, 0x04, SHA256),  # MessageDigest ALG_SHA_256
    (0x16, 0x02, RNG),     # RandomData ALG_SECURE_RANDOM
    (0x12, 0x0A, RSA),     # Signature ALG_RSA_SHA_PKCS1
    (0x13, 0x03, EC),      # KeyAgreement ALG_EC_SVDP_DH_PLAIN
    (0x11, 0x01, 0),       # Cipher ALG_DES_CBC_NOPAD control
)

# JCAlgTest prepare INS, operation INS, and serialized TestSettings shorts.
# Cipher cases reinitialize the retained object because reset clears its session.
RESTORED_CASES = {
    AES: ("aes", 0x31, 0xA3, "0011 000D FFFF 000F 0080 0007 0010 FFFF 0002 0001 0001"),
    SHA256: ("digest", 0x34, 0x41, "0015 0004 FFFF FFFF FFFF 0006 0001 FFFF FFFF 0001 0001"),
    RNG: ("rng", 0x33, 0x42, "0016 0002 FFFF FFFF FFFF 0003 0010 FFFF FFFF 0001 0001"),
    RSA: ("rsa", 0x31, 0x43, "0011 000C 0001 0005 0200 0007 0040 FFFF 0001 0001 0001"),
    EC: ("ec", 0x37, 0x47, "0013 0003 0005 000C 0100 0004 0001 FFFF FFFF 0001 0001"),
}


def factory_cases(mask: int):
    for selector, (name, families) in CASES.items():
        expected = 0x43 if families & mask else 0x01
        yield name, bytes((0x80, 0x32, selector, 0, 0)), bytes((expected, 0x90, 0x00))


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
    for _, apdu, expected in factory_cases(mask):
        command.extend(("--apdu", apdu.hex(), "--expect-apdu-response", expected.hex()))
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


def run_support_probe(mask: int) -> int:
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = ROOT / f"artifacts/logs/selftest-jcalgtest-mask{mask:02x}-{timestamp}.log"
    # JCAlgTest allocates AES and RNG engines before dispatching any command.
    # F103 is its applet-level encoding of CryptoException.NO_SUCH_ALGORITHM.
    startup_error = b"\xF1\x03" if mask & (AES | RNG) else None
    command = [
        sys.executable, str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--passes", "1",
        "--flash-copy", str(ROOT / "build/tests/jcalgtest/flash-vpcd-selftest.bin"),
        "--log", str(log),
        "--apdu", "B0E1000000",
        "--expect-apdu-response", startup_error.hex() if startup_error else JC305_VERSION_RESPONSE,
    ]
    for api, algorithm, family in SUPPORT_CASES:
        reason = 3 if family & mask else 0
        apdu = bytes((0xB0, 0x75, api, 0, 1, algorithm, 0))
        response = startup_error or (bytes((api, reason, 0xFF)) + bytes(24) + b"\x90\x00")
        command.extend(("--apdu", apdu.hex(), "--expect-apdu-response", response.hex()))
    env = dict(os.environ, CHOUPI_SELFTEST_FAIL_MASK=str(mask))
    completed = subprocess.run(command, cwd=ROOT, env=env, check=False)
    status = "PASS" if completed.returncode == 0 else "FAIL"
    print(f"TEST:{status} selftest_jcalgtest_mask_{mask:02x} log={log}")
    return completed.returncode


def run_restored_operation(family: int, mask: int) -> int:
    name, prepare_ins, operation_ins, settings_hex = RESTORED_CASES[family]
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = ROOT / f"artifacts/logs/selftest-restored-{name}-mask{mask:02x}-{timestamp}.log"
    settings = bytes.fromhex(settings_hex)
    prepare = bytes((0xB0, prepare_ins, 0, 0, len(settings))) + settings + b"\x00"
    operation = bytes((0xB0, operation_ins, 0, 0, len(settings))) + settings + b"\x00"
    expected = "F103" if mask & family else "AA9000"
    command = [
        sys.executable, str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--passes", "2",
        "--flash-copy", str(ROOT / "build/tests/jcalgtest/flash-vpcd-selftest.bin"),
        "--log", str(log), "--resume-selftest-fail-mask", str(mask),
        "--apdu", prepare.hex(), "--expect-apdu-response", "AA9000",
        "--resume-apdu", operation.hex(), "--expect-resume-apdu-response", expected,
        "--resume-apdu", "B0E1000000", "--expect-resume-apdu-response", JC305_VERSION_RESPONSE,
    ]
    env = dict(os.environ, CHOUPI_SELFTEST_FAIL_MASK="0")
    completed = subprocess.run(command, cwd=ROOT, env=env, check=False)
    status = "PASS" if completed.returncode == 0 else "FAIL"
    print(f"TEST:{status} selftest_restored_{name}_mask_{mask:02x} log={log}")
    return completed.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--physical-vectors", type=int, choices=range(32), metavar="MASK",
                        help="emit factory APDUs and expected responses for ApduVectorRunner")
    args = parser.parse_args()
    if args.physical_vectors is not None:
        for name, apdu, expected in factory_cases(args.physical_vectors):
            print(f"{name}\t{apdu.hex()}\t{expected.hex()}")
        return 0

    masks = (0, AES, SHA256, RNG, RSA, EC)
    results = [run(mask) for mask in masks]
    results += [run_scp03(mask) for mask in (0, RNG)]
    results += [run_support_probe(mask) for mask in masks]
    results += [run_restored_operation(family, mask)
                for family in RESTORED_CASES for mask in (0, family)]
    failures = sum(1 for result in results if result != 0)
    print(f"TEST:SUMMARY pass={len(results) - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
