#!/usr/bin/env python3
"""REV6-N2 (RTK-07): a LOAD that closes an import cycle is rejected.

The client CAP imports the tables library. Loading the client first stores an
import of a package that is not yet on the card. A tables CAP whose Import
component is patched to import the client (a two-package cycle) or itself must
then be rejected at LOAD; the unpatched tables CAP must still load. Build the
max_crypto PC VM first.
"""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402

BUILD = ROOT / "build/load-only-static-fixture"
FOLDER = "lostatic/tables/javacard/"


def tables_code(extra_import_aid: bytes | None) -> bytes:
    """Tables load code, optionally with one more Import entry (and Directory size)."""
    with ZipFile(BUILD / "tables-cap/lostatic/tables/javacard/tables.cap") as cap:
        parts = {name: cap.read(FOLDER + name + ".cap")
                 for name in vpcd.COMPONENTS if FOLDER + name + ".cap" in cap.namelist()}
    if extra_import_aid is not None:
        entry = bytes((1, 1, len(extra_import_aid))) + extra_import_aid
        imp = bytearray(parts["Import"])
        size, = struct.unpack(">H", imp[1:3])
        imp[1:3] = struct.pack(">H", size + len(entry))
        imp[3] += 1
        parts["Import"] = bytes(imp) + entry
        directory = bytearray(parts["Directory"])
        offset = 3 + 2 * 3  # component_sizes[Import tag 4 - 1]
        current, = struct.unpack(">H", directory[offset:offset + 2])
        directory[offset:offset + 2] = struct.pack(">H", current + len(entry))
        parts["Directory"] = bytes(directory)
    return b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300)
    client_cap = BUILD / "client-cap/lostatic/client/javacard/client.cap"
    tables_aid = bytes.fromhex("A00000015100000A")
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    with empty_card_session("import-cycle-vpcd") as (connection, scp):
        code, client_aid, _ = vpcd.load_code(client_cap)
        vpcd.load_package(scp, code, client_aid)
        for label, extra in (("two-package cycle", client_aid),
                             ("self import", tables_aid)):
            try:
                vpcd.load_package(scp, tables_code(extra), tables_aid,
                                  expected_final_statuses=(0x6A80, 0x6985))
                expect(f"{label} rejected at LOAD", True)
            except Exception as error:  # accepted LOAD is not the expected status
                print(f"TEST:TRACE {label}: {error}")
                expect(f"{label} rejected at LOAD", False)
        try:
            vpcd.load_package(scp, tables_code(None), tables_aid)
            expect("unpatched library still loads after the rejected cycles", True)
        except Exception as error:
            print(f"TEST:TRACE control: {error}")
            expect("unpatched library still loads after the rejected cycles", False)
    print(f"TEST:SUMMARY pass={3 - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
