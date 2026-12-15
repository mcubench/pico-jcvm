#!/usr/bin/env python3
"""CAPIN-12 C12-04: a LOAD that fails after the CAP record is stored leaves nothing.

The test hook CHOUPI_TEST_FAIL_LOAD_PUBLISH_ONCE fails the first LOAD right
after the CAP-store write. The refused LOAD must not appear in GET STATUS and
the identical LOAD must then succeed, also across an emulator restart. Build
the max_crypto PC VM first.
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
from import_cycle_vpcd_test import tables_code  # noqa: E402

TABLES_AID = bytes.fromhex("A00000015100000A")
REFUSED = (0x6A80, 0x6985, 0x6581, 0x6F00)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    code = tables_code(None)
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    os.environ["CHOUPI_TEST_FAIL_LOAD_PUBLISH_ONCE"] = "1"
    with empty_card_session("load-publish-failure-vpcd") as (connection, scp):
        try:
            vpcd.load_package(scp, code, TABLES_AID, REFUSED)
            refused = True
        except RuntimeError as error:  # 9000 is outside the refusal list
            print(f"TEST:TRACE {error}")
            refused = False
        expect("LOAD failing after the CAP-store write is refused", refused)
        listing = vpcd.get_status(scp, 0x20)
        expect("the refused package is absent from GET STATUS",
               TABLES_AID not in listing)
        try:
            vpcd.load_package(scp, code, TABLES_AID)
            expect("the identical LOAD succeeds immediately", True)
        except RuntimeError as error:
            print(f"TEST:TRACE {error}")
            expect("the identical LOAD succeeds immediately", False)
        expect("the retried package is listed",
               TABLES_AID in vpcd.get_status(scp, 0x20))

    # F12-01: after a refused LOAD and a successful retry, a process restart on
    # the saved storage must show exactly the retried package, and everything must
    # delete cleanly. The client package and one instance give --resume an applet
    # to anchor on (the client imports the tables library).
    client_code, client_aid, client_applets = vpcd.load_code(
        ROOT / "build/load-only-static-fixture/client-cap/lostatic/client/javacard/client.cap")
    instance = client_applets[0]  # --resume anchors on an instance AID equal to its applet AID
    name = "load-publish-failure-restart-vpcd"
    os.environ["CHOUPI_TEST_FAIL_LOAD_PUBLISH_ONCE"] = "1"
    with empty_card_session(name, persist=True) as (connection, scp):
        try:
            vpcd.load_package(scp, code, TABLES_AID, REFUSED)
            refused = True
        except RuntimeError as error:
            print(f"TEST:TRACE {error}")
            refused = False
        expect("restart case: LOAD failing after the CAP-store write is refused", refused)
        vpcd.load_package(scp, code, TABLES_AID)
        vpcd.load_package(scp, client_code, client_aid)
        vpcd.install_applet(scp, client_aid, client_applets[0], instance)
        before = vpcd.get_status(scp, 0x20)
    os.environ.pop("CHOUPI_TEST_FAIL_LOAD_PUBLISH_ONCE", None)
    with empty_card_session(name, True, instance, True) as (connection, scp):
        after = vpcd.get_status(scp, 0x20)
        expect("after restart the package listing is identical",
               after == before and before.count(TABLES_AID) == 1)
        expect("both packages are listed after restart",
               TABLES_AID in after and client_aid in after)
        try:
            vpcd.delete_object(scp, instance, False, "delete instance after restart")
            vpcd.delete_object(scp, client_aid, True, "delete client after restart")
            vpcd.delete_object(scp, TABLES_AID, True, "delete tables after restart")
            expect("the retried package and its dependants delete cleanly after restart", True)
        except RuntimeError as error:
            print(f"TEST:TRACE {error}")
            expect("the retried package and its dependants delete cleanly after restart", False)
        try:
            vpcd.load_package(scp, code, TABLES_AID)
            expect("the slot is reusable after the delete", True)
        except RuntimeError as error:
            print(f"TEST:TRACE {error}")
            expect("the slot is reusable after the delete", False)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
