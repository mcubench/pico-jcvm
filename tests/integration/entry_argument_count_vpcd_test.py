#!/usr/bin/env python3
"""CAPIN-12 C12-08: a method-offset entry must supply every argument slot.

Applet.process(APDU) declares two argument slots (this, apdu). With the test
hook CHOUPI_TEST_PROCESS_ONE_ARGUMENT=1 the VM supplies one word instead, so the
second slot would hold stale stack contents. The entry must be refused rather
than run. Control: the same applet processes the same APDU normally without the
hook. Needs CHOUPI_ENABLE_TEST_HOOKS=ON tools/build-pc --profile max_crypto and
the cap-upgrade fixture (tools/build-cap-upgrade-fixture).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402
from cap_upgrade_vpcd_test import PACKAGE_AID, APPLET_AID  # noqa: E402

CAP = ROOT / "build/cap-upgrade-fixture/v1-cap/capupgrade/javacard/capupgrade.cap"


def main() -> int:
    builder = ROOT / "tools/build-cap-upgrade-fixture"
    if not CAP.is_file():
        subprocess.run([str(builder)], cwd=ROOT, check=True, timeout=300,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    code, package_aid, applets = vpcd.load_code(CAP)
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    def run(hook: bool) -> tuple[bytes, bytes]:
        if hook:
            os.environ["CHOUPI_TEST_PROCESS_ONE_ARGUMENT"] = "1"
        else:
            os.environ.pop("CHOUPI_TEST_PROCESS_ONE_ARGUMENT", None)
        with empty_card_session("entry-argument-count-vpcd") as (connection, scp):
            vpcd.load_package(scp, code, package_aid)
            vpcd.install_applet(scp, package_aid, applets[0], applets[0])
            select = bytes((0x00, 0xA4, 0x04, 0x00, len(applets[0]))) + applets[0]
            chosen = vpcd.exchange(connection, select + b"\x00", "SELECT applet")
            apdu = vpcd.exchange(connection, bytes.fromhex("8010000000"), "applet APDU")
            # F12-02/03: the refusal must not wedge the session; the ISD still selects.
            isd = vpcd.exchange(connection, bytes.fromhex("00A4040008A000000151000000"),
                                "SELECT ISD")
            return chosen, apdu, isd

    chosen, control, _ = run(False)
    print(f"TEST:TRACE control SELECT {chosen.hex().upper()} APDU {control.hex().upper()}")
    expect("control: the applet is selected and processes the APDU",
           chosen[-2:] == b"\x90\x00" and control[-2:] == b"\x90\x00")
    chosen, short, isd = run(True)
    print(f"TEST:TRACE one-argument SELECT {chosen.hex().upper()} APDU {short.hex().upper()}")
    # The SELECT itself enters Applet.process(APDU); with the argument check the
    # entry is refused there. Without it the SELECT succeeds on stale slots.
    expect("a process entry supplying too few words is refused at SELECT with 6F00",
           chosen[-2:] == b"\x6F\x00")
    expect("the session still works after the refusal (ISD selects)",
           isd[-2:] == b"\x90\x00")
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
