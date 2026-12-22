#!/usr/bin/env python3
"""CAPIN-12 C12R2-02: an executable-module (Applet component) AID is part of the
admission namespace.

Two packages with distinct package AIDs but the same module AID both loaded and
GET STATUS 10 listed the module twice. LOAD must refuse a package whose module
AID equals another package's module, an installed instance or a resident ROM
package, leaving nothing behind; the valid client and a second client with its
own module still load. The Header may grow by one byte: the client's package AID is 8
bytes and its module AID 9 bytes. Build the max_crypto PC VM first.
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
TABLES_AID = bytes.fromhex("A00000015100000A")
REFUSED = (0x6A80,)
OTHER_PACKAGE = bytes.fromhex("A00000015100000E")
FREE_MODULE = bytes.fromhex("A00000015100000E01")
INSTANCE = bytes.fromhex("A00000015100BEEF01")
ROM_MODULE = bytes.fromhex("A00000006202020801")  # resident framework/util, 9 bytes


SSD_PREFIX = bytes.fromhex("07A000000151535008A000000151535041")


def check_sd_recovery(scp: vpcd.Scp03) -> None:
    """GP-05: each invalid command is followed by a valid operation in-session."""
    def step(ins: int, p1: int, data: bytes, label: str, expected: tuple[int, ...]) -> None:
        scp.command(ins, p1, 0, data, label, expected)  # raises on another status
        print(f"TEST:PASS GP-05 recovery {label}", flush=True)

    install = SSD_PREFIX + vpcd.lv(INSTANCE) + bytes.fromhex("01800000")
    step(0xE6, 0x0C, install[:-2], "missing SD parameters", REFUSED)
    step(0xE6, 0x0C, install, "create SD", (0x9000,))
    delete = b"\x4f" + vpcd.lv(INSTANCE)
    step(0xE4, 0, delete[:-1], "incomplete DELETE AID", REFUSED)
    step(0xE4, 0, delete, "delete SD", (0x9000,))
    init = vpcd.lv(TABLES_AID) + vpcd.lv(vpcd.ISD_AID) + bytes(3)
    step(0xE6, 2, init, "prepare LOAD", (0x9000,))
    step(0xE8, 0x80, b"\xe2\x00", "empty DAP block", REFUSED)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client_code, client_aid, applets = vpcd.load_code(
        BUILD / "client-cap/lostatic/client/javacard/client.cap")
    module = applets[0]
    if len(module) != len(INSTANCE) or len(client_aid) != len(OTHER_PACKAGE):
        raise RuntimeError("fixture AID lengths changed; adjust the same-length patches")
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    def variant(package_aid: bytes, module_aid: bytes) -> bytes:
        code = client_code.replace(module, module_aid, 1)
        code = bytearray(code.replace(vpcd.lv(client_aid), vpcd.lv(package_aid), 1))
        # The Header and its Directory entry both carry its payload length.
        size = int.from_bytes(code[1:3], "big") + len(package_aid) - len(client_aid)
        assert code[3 + size] == 2 and code[6 + size:8 + size] == code[1:3]
        code[1:3] = code[6 + size:8 + size] = size.to_bytes(2, "big")
        return bytes(code)

    with empty_card_session("aid-namespace-module-vpcd") as (connection, scp):
        check_sd_recovery(scp)
        vpcd.load_package(scp, tables_code_for(None), TABLES_AID)
        vpcd.load_package(scp, client_code, client_aid)
        scp.command(0xE6, 0x0C, 0, SSD_PREFIX + vpcd.lv(module) + bytes.fromhex("01800000"),
                    "SSD cannot take an uninstantiated module AID", (0x6A80,))
        vpcd.install_applet(scp, client_aid, module, INSTANCE)

        def refused(label: str, package_aid: bytes, module_aid: bytes) -> None:
            try:
                vpcd.load_package(scp, variant(package_aid, module_aid), package_aid, REFUSED)
                ok = True
            except RuntimeError as error:  # 9000 is outside the refusal list
                print(f"TEST:TRACE {label}: {error}")
                ok = False
            expect(f"{label} is refused", ok)
            if not ok:
                vpcd.delete_object(scp, package_aid, True, "delete wrongly accepted package")
            expect(f"{label} leaves no package",
                   b"\x4f" + vpcd.lv(package_aid) not in vpcd.get_status(scp, 0x20))

        third = FREE_MODULE[:-1] + b"\x03"
        refused("package equal to a loaded module", module, FREE_MODULE)
        refused("module equal to its own package", third, third)
        vpcd.load_package(scp, variant(third, FREE_MODULE), third)
        vpcd.install_applet(scp, third, FREE_MODULE, module, REFUSED)
        expect("foreign module is not installed", module not in vpcd.get_status(scp, 0x40))
        refused("module equal to an existing package", OTHER_PACKAGE, third)
        vpcd.delete_object(scp, third, True, "delete control package")
        refused("LOAD with another package's module AID", OTHER_PACKAGE, module)
        refused("LOAD with an installed instance's AID as module", OTHER_PACKAGE, INSTANCE)
        refused("LOAD with a resident ROM package AID as module", OTHER_PACKAGE, ROM_MODULE)
        vpcd.load_package(scp, variant(OTHER_PACKAGE, FREE_MODULE), OTHER_PACKAGE)
        expect("a second client with its own module AID still loads", True)
        modules = vpcd.get_status(scp, 0x10)
        vpcd.install_applet(scp, OTHER_PACKAGE, FREE_MODULE, FREE_MODULE)
        expect("each module is listed once",
               modules.count(module) == 1 and modules.count(FREE_MODULE) == 1)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
