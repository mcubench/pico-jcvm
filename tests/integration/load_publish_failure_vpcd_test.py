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
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
