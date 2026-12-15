#!/usr/bin/env python3
"""Review finding #17: LOAD initializes a package's static arrays.

The tables package has no applet and is only loaded. Its StaticField
component carries an array_init entry for Tables.TABLE. The client package,
installed afterwards, must read TABLE[1] == 0x22. Build the max_crypto PC VM
first.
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

BUILD = ROOT / "build/load-only-static-fixture"
TABLES_AID = bytes.fromhex("A00000015100000A")


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300)
    tables_cap = BUILD / "tables-cap/lostatic/tables/javacard/tables.cap"
    client_cap = BUILD / "client-cap/lostatic/client/javacard/client.cap"
    with empty_card_session("load-only-static-vpcd") as (connection, scp):
        # load_code() requires an Applet component, so pack the library here.
        with ZipFile(tables_cap) as cap:
            folder = "lostatic/tables/javacard/"
            tables_code = b"".join(
                cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                if folder + name + ".cap" in cap.namelist())
        # A static array initializer that cannot be applied (unknown array
        # type) rejects the LOAD and leaves no half-initialized package.
        # CAPIN-12 C12-02: byte[] initializer against a short[] Descriptor
        # field (type_desc 01 B0 -> 01 C0) must be refused at LOAD.
        mismatched = bytearray(tables_code)
        at = 0
        while at < len(mismatched) and mismatched[at] != 11:
            at += 3 + int.from_bytes(mismatched[at + 1:at + 3], "big")
        end = at + 3 + int.from_bytes(mismatched[at + 1:at + 3], "big")
        hit = mismatched.find(b"\x01\xB0", at, end)
        if hit < 0:
            print("TEST:FAIL no byte[] type descriptor found to mutate")
            print("TEST:SUMMARY pass=0 fail=1")
            return 1
        mismatched[hit + 1] = 0xC0
        try:
            rejected = vpcd.load_package(
                scp, bytes(mismatched), TABLES_AID,
                expected_final_statuses=(0x6985, 0x6A80, 0x6581, 0x6F00))
        except RuntimeError:  # the helper raises on an accepted LOAD (9000)
            rejected = b"\x90\x00"
        if rejected[-2:] == b"\x90\x00":
            print("TEST:FAIL a LOAD with a mismatched array initializer type was accepted")
            print("TEST:SUMMARY pass=0 fail=1")
            return 1
        print(f"TEST:PASS mismatched array initializer type rejected "
              f"({rejected[-2:].hex().upper()})")
        patched = bytearray(tables_code)
        at = 0
        while at < len(patched) and patched[at] != 8:
            at += 3 + int.from_bytes(patched[at + 1:at + 3], "big")
        patched[at + 9] = 9
        rejected = vpcd.load_package(scp, bytes(patched), TABLES_AID,
                                     expected_final_statuses=(0x6985, 0x6A80, 0x6581, 0x6F00))
        if rejected[-2:] == b"\x90\x00":
            print("TEST:FAIL a LOAD with an unapplicable array initializer was accepted")
            print("TEST:SUMMARY pass=0 fail=1")
            return 1
        print(f"TEST:PASS unapplicable array initializer rejected "
              f"({rejected[-2:].hex().upper()})")
        vpcd.load_package(scp, tables_code, TABLES_AID)
        code, package_aid, applets = vpcd.load_code(client_cap)
        vpcd.load_package(scp, code, package_aid)
        vpcd.install_applet(scp, package_aid, applets[0], applets[0])
        select = bytes((0x00, 0xA4, 0x04, 0x00, len(applets[0]))) + applets[0]
        response = vpcd.exchange(connection, select, "SELECT client")
        if response[-2:] != b"\x90\x00":
            raise RuntimeError(f"SELECT client failed: {response.hex().upper()}")
        response = vpcd.exchange(connection, bytes.fromhex("8010000000"),
                                 "read TABLE[1] of the LOAD-only package")
        if response.hex().upper() != "229000":
            print("TEST:FAIL client read of the LOAD-only package's static array "
                  f"returned {response.hex().upper()}, expected 229000 (EE = null)")
            print("TEST:SUMMARY pass=0 fail=1")
            return 1
        print("TEST:PASS LOAD initialized the library's static array")
        # Reset: the initialized array is persistent, not rebuilt or lost.
        vpcd.send_message(connection, b"\x02")
        vpcd.send_message(connection, b"\x04")
        vpcd.receive_message(connection)
        vpcd.exchange(connection, select, "SELECT client after reset")
        response = vpcd.exchange(connection, bytes.fromhex("8010000000"),
                                 "read TABLE[1] after reset")
        if response.hex().upper() != "229000":
            print(f"TEST:FAIL after reset TABLE[1] read {response.hex().upper()}")
            print("TEST:SUMMARY pass=2 fail=1")
            return 1
        print("TEST:PASS the initialized array survives a reset")
        # Deletion and reload: the old state is gone and the reload initializes
        # the array again.
        vpcd.exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")
        scp = vpcd.Scp03(connection)
        scp.authenticate()
        client_package = vpcd.load_code(client_cap)[1]
        vpcd.delete_object(scp, client_package, True, "DELETE client package")
        vpcd.delete_object(scp, TABLES_AID, True, "DELETE tables package")
        vpcd.load_package(scp, tables_code, TABLES_AID)
        vpcd.load_package(scp, code, package_aid)
        vpcd.install_applet(scp, package_aid, applets[0], applets[0])
        vpcd.exchange(connection, select, "SELECT reinstalled client")
        response = vpcd.exchange(connection, bytes.fromhex("8010000000"),
                                 "read TABLE[1] after DELETE and reload")
        if response.hex().upper() != "229000":
            print(f"TEST:FAIL after DELETE and reload TABLE[1] read {response.hex().upper()}")
            print("TEST:SUMMARY pass=3 fail=1")
            return 1
        print("TEST:PASS DELETE then reload initializes the array again")
        print("TEST:SUMMARY pass=4 fail=0")
        return 0
    if response.hex().upper() == "229000":
        print("TEST:PASS LOAD initialized the library's static array")
        print("TEST:SUMMARY pass=1 fail=0")
        return 0
    print("TEST:FAIL client read of the LOAD-only package's static array "
          f"returned {response.hex().upper()}, expected 229000 (EE = null)")
    print("TEST:SUMMARY pass=0 fail=1")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
