#!/usr/bin/env python3
"""CAPIN-12 C12R2-03: the static array initializer check uses the parser's base.

The tables library has one static byte[] field and a Descriptor type table of
[count][cp entry][int][byte[]]. The type table is rewritten to
[count][cp entry][int][short[]][byte[]] and the method's return type is moved to the
last entry so only base 0 fits every record: field type offset 6 is short[] when
type offsets count from the table start (base 0, the only base under which the
method records stay valid) and byte[] when they count 2 bytes later (base 2).
The byte[] initializer contradicts the field under the base the parser chose, so
LOAD must be refused; accepting it because the other base would match is the
defect. Control: the unmodified library loads. Build the max_crypto PC VM first.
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
REFUSED = (0x6985, 0x6A80, 0x6581, 0x6F00)


def images() -> tuple[bytes, bytes]:
    folder = "lostatic/tables/javacard/"
    with ZipFile(BUILD / "tables-cap/lostatic/tables/javacard/tables.cap") as cap:
        parts = {name: cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                 if folder + name + ".cap" in cap.namelist()}
    control = b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)
    descriptor = bytearray(parts["Descriptor"])
    tail = bytes.fromhex("01B0")
    if not descriptor.endswith(tail):
        raise RuntimeError("unexpected Descriptor type table")
    descriptor[-2:-2] = bytes.fromhex("01C0")  # short[] before the byte[] entry
    descriptor[1:3] = (int.from_bytes(descriptor[1:3], "big") + 2).to_bytes(2, "big")
    # Method record 0 starts at 3 + 1 + 9 + 7; its type_offset is at +4. Point it at
    # the last entry (offset 8): valid counted from the table start, past the end of
    # the table counted 2 bytes later, so only base 0 fits every record.
    if descriptor[24:26] != bytes.fromhex("0004"):
        raise RuntimeError("unexpected method type offset")
    descriptor[24:26] = bytes.fromhex("0008")
    directory = bytearray(parts["Directory"])
    entry = 3 + 2 * 10  # component_sizes[Descriptor tag 11 - 1]
    size = int.from_bytes(directory[entry:entry + 2], "big")
    if size != len(parts["Descriptor"]) - 3:
        raise RuntimeError(f"Directory Descriptor size {size} != {len(parts['Descriptor']) - 3}")
    directory[entry:entry + 2] = (size + 2).to_bytes(2, "big")
    parts["Descriptor"], parts["Directory"] = bytes(descriptor), bytes(directory)
    mutated = b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)
    return control, mutated


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    control, mutated = images()
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    with empty_card_session("static-initializer-type-base-vpcd") as (connection, scp):
        status = vpcd.load_package(scp, mutated, TABLES_AID, REFUSED + (0x9000,))[-2:]
        print(f"TEST:TRACE type-base contradiction -> {status.hex().upper()}")
        expect("an initializer contradicting the parser-selected type base is refused",
               status != b"\x90\x00")
        if status == b"\x90\x00":
            vpcd.delete_object(scp, TABLES_AID, True, "delete the wrongly accepted package")
        expect("no package is left after the refusal",
               TABLES_AID not in vpcd.get_status(scp, 0x20))
        vpcd.load_package(scp, control, TABLES_AID)
        expect("control: the unmodified library loads", True)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
