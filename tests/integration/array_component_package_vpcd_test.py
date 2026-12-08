#!/usr/bin/env python3
"""REV6-B11 (RTK-03): reference arrays keep their defining package.

A library allocates T[]; an applet whose constant pool holds an unrelated U at
the same index must not cast, store into or read it as U[], also after the
array was kept in a persistent field and the card was reset. A same-type
applet must still be able to use it. Build the max_crypto PC VM first.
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

BUILD = ROOT / "build/array-component-fixture"
LIB_AID = bytes.fromhex("A000000153000001")
ATTACK_AID = bytes.fromhex("A00000015300000201")
CONTROL_AID = bytes.fromhex("A00000015300000301")
failures = 0


def check(label: str, actual: bytes, expected: str) -> None:
    global failures
    ok = actual.hex().upper() == expected
    failures += 0 if ok else 1
    print(f"TEST:{'PASS' if ok else 'FAIL'} {label} -> {actual.hex().upper()}"
          + ("" if ok else f" (expected {expected})"))


def library_code(path: Path) -> bytes:
    with ZipFile(path) as cap:
        folder = next(n for n in cap.namelist() if n.endswith("Header.cap"))[:-len("Header.cap")]
        return b"".join(cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                        if folder + name + ".cap" in cap.namelist())


def main() -> int:
    subprocess.run(["bash", str(ROOT / "tests/fixtures/local/array_component_fixture/build-fixture.sh")],
                   cwd=ROOT, check=True, timeout=600, stdout=subprocess.DEVNULL)
    with empty_card_session("array-component-package-vpcd") as (connection, scp):
        vpcd.load_package(scp, library_code(BUILD / "cap/lib/rtklib/javacard/rtklib.cap"), LIB_AID)
        for name, aid in (("control", CONTROL_AID), ("attack", ATTACK_AID)):
            code, package_aid, applets = vpcd.load_code(
                BUILD / f"cap/{name}/rtk{name}/javacard/rtk{name}.cap")
            vpcd.load_package(scp, code, package_aid)
            vpcd.install_applet(scp, package_aid, applets[0], applets[0])

        def select(aid: bytes) -> None:
            vpcd.exchange(connection, bytes((0, 0xA4, 4, 0, len(aid))) + aid, "SELECT")

        def apdu(ins: int, label: str) -> bytes:
            return vpcd.exchange(connection, bytes((0x80, ins, 0, 0, 0)), label)

        def reset() -> None:
            vpcd.send_message(connection, b"\x02")
            vpcd.send_message(connection, b"\x04")
            vpcd.receive_message(connection)

        select(CONTROL_AID)
        check("same-type applet uses the library's T[]", apdu(0x30, "control probe"), "C1039000")
        select(ATTACK_AID)
        check("colliding-index applet cannot cast it to U[]", apdu(0x30, "attack probe"), "4C029000")

        select(CONTROL_AID)
        check("control keeps a library array in a persistent field", apdu(0x31, "control save"), "90009000")
        select(ATTACK_AID)
        check("attack keeps a library array in a persistent field", apdu(0x31, "attack save"), "90009000")
        reset()
        select(CONTROL_AID)
        check("same-type applet uses the restored array", apdu(0x32, "control restored"), "C1039000")
        select(ATTACK_AID)
        check("colliding-index applet cannot use the restored array", apdu(0x32, "attack restored"), "4C019000")
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
