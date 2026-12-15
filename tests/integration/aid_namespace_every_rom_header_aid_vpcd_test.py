#!/usr/bin/env python3
"""CAPIN-12 C12R2-01: no LOAD may take the AID of a resident ROM package.

The SDK build lists every resident public package AID (build.xml, `0xA0:..`).
The eight-byte tables library is renamed (same-length Header patch) to each
eight-byte ROM AID and must be refused with nothing left behind; the unmodified
library then loads. javacardx.biometry A000000062020202 was accepted by the
hand-kept table. Build the max_crypto PC VM first.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402
from import_cycle_vpcd_test import tables_code as tables_code_for  # noqa: E402

BUILD_XML = ROOT / "choupi/javacard-sdk/javacard-api/build.xml"
TABLES_AID = bytes.fromhex("A00000015100000A")
REFUSED = (0x6A80, 0x6985, 0x6A88, 0x6A84, 0x6A86, 0x6F00)


def rom_aids(length: int) -> list[bytes]:
    found = set()
    for match in re.finditer(r'0xA0(?::0x[0-9A-Fa-f]{2}){4,15}', BUILD_XML.read_text()):
        aid = bytes(int(part, 16) for part in match.group(0).split(":"))
        if len(aid) == length:
            found.add(aid)
    return sorted(found)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    code = tables_code_for(None)
    aids = rom_aids(len(TABLES_AID))
    if len(aids) < 3:
        raise RuntimeError(f"expected several eight-byte ROM AIDs, found {aids}")
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    with empty_card_session("aid-namespace-rom-header-vpcd") as (connection, scp):
        for aid in aids:
            renamed = code.replace(TABLES_AID, aid, 1)
            assert len(renamed) == len(code) and renamed != code
            try:
                vpcd.load_package(scp, renamed, aid, REFUSED)
                refused = True
            except RuntimeError as error:  # 9000 is outside the refusal list
                print(f"TEST:TRACE {aid.hex().upper()}: {error}")
                refused = False
            expect(f"LOAD named as ROM package {aid.hex().upper()} is refused", refused)
            if not refused:
                vpcd.delete_object(scp, aid, True, "delete wrongly accepted package")
            expect(f"{aid.hex().upper()} is absent after the refusal",
                   aid not in vpcd.get_status(scp, 0x20))
        vpcd.load_package(scp, code, TABLES_AID)
        expect("the unmodified library still loads", True)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
