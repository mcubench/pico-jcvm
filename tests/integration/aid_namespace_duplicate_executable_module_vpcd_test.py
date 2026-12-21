#!/usr/bin/env python3
"""CAPIN-12 C12R2-02: an executable-module (Applet component) AID is part of the
admission namespace.

Two packages with distinct package AIDs but the same module AID both loaded and
GET STATUS 10 listed the module twice. LOAD must refuse a package whose module
AID equals another package's module, an installed instance or a resident ROM
package, leaving nothing behind; the valid client and a second client with its
own module still load. Same-length patches only: the client's package AID is 8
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
REFUSED = (0x6A80, 0x6985, 0x6A88, 0x6A84, 0x6A86, 0x6F00)
OTHER_PACKAGE = bytes.fromhex("A00000015100000E")
FREE_MODULE = bytes.fromhex("A00000015100000E01")
INSTANCE = bytes.fromhex("A00000015100BEEF01")
ROM_MODULE = bytes.fromhex("A00000006202020801")  # resident framework/util, 9 bytes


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
        code = client_code.replace(client_aid, package_aid, 1).replace(module, module_aid, 1)
        assert len(code) == len(client_code) and code != client_code
        return code

    with empty_card_session("aid-namespace-module-vpcd") as (connection, scp):
        vpcd.load_package(scp, tables_code_for(None), TABLES_AID)
        vpcd.load_package(scp, client_code, client_aid)
        ssd = bytes.fromhex("07A000000151535008A000000151535041")
        scp.command(0xE6, 0x0C, 0, ssd + vpcd.lv(module) + bytes.fromhex("01800000"),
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
                   package_aid not in vpcd.get_status(scp, 0x20))

        refused("LOAD with another package's module AID", OTHER_PACKAGE, module)
        refused("LOAD with an installed instance's AID as module", OTHER_PACKAGE, INSTANCE)
        refused("LOAD with a resident ROM package AID as module", OTHER_PACKAGE, ROM_MODULE)
        vpcd.load_package(scp, variant(OTHER_PACKAGE, FREE_MODULE), OTHER_PACKAGE)
        expect("a second client with its own module AID still loads", True)
        modules = vpcd.get_status(scp, 0x10)
        expect("each module is listed once",
               modules.count(module) == 1 and modules.count(FREE_MODULE) == 1)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
