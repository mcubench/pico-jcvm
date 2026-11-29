#!/usr/bin/env python3
"""Gap G3 (docs/security/check-inventory.md): cross-package static offsets.

A client package writes and reads two short statics of a LOAD-only library
package. Both sit at non-zero static-image offsets, so a wrong byte order
for external static field offsets shows up as a wrong slot or an exception.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402

BUILD = ROOT / "build/static-offset-fixture"
LIB_AID = bytes.fromhex("A00000015100000C")
# (APDU, expected response): FIRST, SECOND, REF-is-null, outcome, SW.
CASES = (
    ("8030123406", "1234000001009000"),
    ("8031ABCD06", "1234ABCD01009000"),
    ("8030000106", "0001ABCD01009000"),
)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-static-offset-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL)
    lib_cap = BUILD / "lib-cap/staticoffset/lib/javacard/lib.cap"
    client_cap = BUILD / "client-cap/staticoffset/client/javacard/client.cap"
    failures = 0
    with empty_card_session("static-offset-vpcd") as (connection, scp):
        with ZipFile(lib_cap) as cap:
            folder = "staticoffset/lib/javacard/"
            lib_code = b"".join(
                cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                if folder + name + ".cap" in cap.namelist())
        vpcd.load_package(scp, lib_code, LIB_AID)
        code, package_aid, applets = vpcd.load_code(client_cap)
        vpcd.load_package(scp, code, package_aid)
        vpcd.install_applet(scp, package_aid, applets[0], applets[0])
        select = bytes((0x00, 0xA4, 0x04, 0x00, len(applets[0]))) + applets[0]
        response = vpcd.exchange(connection, select, "SELECT client")
        if response[-2:] != b"\x90\x00":
            raise RuntimeError(f"SELECT client failed: {response.hex().upper()}")
        for apdu, expected in CASES:
            actual = vpcd.exchange(connection, bytes.fromhex(apdu),
                                   f"static offset {apdu}").hex().upper()
            status = "PASS" if actual == expected else "FAIL"
            failures += status == "FAIL"
            print(f"TEST:{status} apdu={apdu} expected={expected} actual={actual}")
    print(f"TEST:SUMMARY pass={len(CASES) - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
