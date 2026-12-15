#!/usr/bin/env python3
"""CAPIN-12 C12-01: LOAD and INSTALL refuse AIDs that collide across namespaces.

Package, instance, ISD and ROM package AIDs share one admission namespace.
Every refused request must leave the card unchanged: the follow-up valid
INSTALL or LOAD still succeeds. Build the max_crypto PC VM first.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402
from import_cycle_vpcd_test import tables_code as tables_code_for  # noqa: E402

BUILD = ROOT / "build/load-only-static-fixture"
REFUSED = (0x6A80, 0x6985, 0x6A88, 0x6A84, 0x6A86, 0x6F00)
ISD_AID = bytes.fromhex("A000000151000000")
ROM_AID = bytes.fromhex("A0000000620101")  # javacard.framework
ROM_AID8 = bytes.fromhex("A000000062010101")  # framework.service
GOOD_INSTANCE = bytes.fromhex("A00000015100DEAD")


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300)
    client_code, client_aid, client_applets = vpcd.load_code(
        BUILD / "client-cap/lostatic/client/javacard/client.cap")
    tables_aid = bytes.fromhex("A00000015100000A")
    tables_code = tables_code_for(None)
    applet = client_applets[0]
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    def refused(label: str, action) -> None:
        # The helpers raise on any status outside the list they are given, so
        # passing the refusal statuses makes an accepted request (9000) raise.
        try:
            action()
            expect(f"{label} refused", True)
        except Exception as error:
            print(f"TEST:TRACE {label}: {error}")
            expect(f"{label} refused", False)

    with empty_card_session("aid-namespace-vpcd") as (connection, scp):
        # The tables library goes first so its package AID is taken.
        vpcd.load_package(scp, tables_code, tables_aid)
        vpcd.load_package(scp, client_code, client_aid)
        for label, aid in (("instance equal to a package AID", tables_aid),
                           ("instance equal to its own package AID", client_aid),
                           ("instance equal to the ISD AID", ISD_AID),
                           ("instance equal to a ROM package AID", ROM_AID)):
            refused(label, lambda aid=aid: vpcd.install_applet(
                scp, client_aid, applet, aid, REFUSED))
        vpcd.install_applet(scp, client_aid, applet, GOOD_INSTANCE)
        expect("valid INSTALL still succeeds after the refusals", True)
        vpcd.delete_object(scp, GOOD_INSTANCE, False, "delete good instance")

        # A package AID must not equal an installed instance, the ISD or a ROM
        # package. Same-length patch of the Header AID keeps every size valid.
        vpcd.install_applet(scp, client_aid, applet, GOOD_INSTANCE)
        for label, aid in (("LOAD of a package whose AID is an instance",
                            GOOD_INSTANCE),
                           ("LOAD of a package whose AID is the ISD", ISD_AID),
                           ("LOAD of a package whose AID is a ROM package",
                            ROM_AID8)):
            renamed = tables_code.replace(tables_aid, aid, 1)
            assert len(renamed) == len(tables_code) and renamed != tables_code
            refused(label, lambda renamed=renamed, aid=aid: vpcd.load_package(
                scp, renamed, aid, REFUSED))
        vpcd.delete_object(scp, GOOD_INSTANCE, False, "delete good instance")
        vpcd.delete_object(scp, client_aid, True, "delete client")
        vpcd.delete_object(scp, tables_aid, True, "delete tables")
        vpcd.load_package(scp, tables_code, tables_aid)
        expect("valid LOAD still succeeds after the refusals", True)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
