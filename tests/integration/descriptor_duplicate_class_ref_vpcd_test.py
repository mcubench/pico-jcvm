#!/usr/bin/env python3
"""CAPIN-12 C12-05: two Descriptor classes naming one Class record are refused.

JCAlgTest has ten classes and no Export component, so the Export-against-
Descriptor check (valid_export_class_offsets) cannot refuse the mutation first.
Classes 4 and 7 have the same shape (flags, no interfaces, no fields, one
method), so giving class 7 class 4's reference keeps every count, bound and
per-class check valid and only the one-to-one check can object. Control: the
unmodified CAP loads. Build the max_crypto PC VM first.
"""

from __future__ import annotations

import itertools
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402
from fixture_paths import fixture_path  # noqa: E402

CAP = fixture_path("jcalgtest.cap.1.8.6-jc32", ROOT)  # pinned fixture, not a workspace build
FOLDER = "algtest/javacard/"
AID = bytes.fromhex("4A43416C6754657374")
REFUSED = (0x9000, 0x6A80, 0x6985, 0x6F00, 0x6581)


def images() -> tuple[bytes, bytes, tuple[int, int]]:
    with ZipFile(CAP) as archive:
        parts = {name: archive.read(FOLDER + name + ".cap") for name in vpcd.COMPONENTS
                 if FOLDER + name + ".cap" in archive.namelist()}
    if "Export" in parts:
        raise RuntimeError("fixture now has an Export; the case no longer isolates C12-05")
    descriptor = bytearray(parts["Descriptor"])
    body = descriptor[3:]
    starts, offset = [], 1
    for _ in range(body[0]):
        starts.append(offset)
        interfaces = body[offset + 4]
        fields = int.from_bytes(body[offset + 5:offset + 7], "big")
        methods = int.from_bytes(body[offset + 7:offset + 9], "big")
        offset += 9 + interfaces * 2 + fields * 7 + methods * 12

    def shape(index: int) -> bytes:
        return bytes(body[starts[index] + 1:starts[index] + 2] +
                     body[starts[index] + 4:starts[index] + 9])

    pair = next(((i, j) for i, j in itertools.combinations(range(len(starts)), 2)
                 if shape(i) == shape(j)), None)
    if pair is None:
        raise RuntimeError("no two classes share a shape")
    first, second = 3 + starts[pair[0]] + 2, 3 + starts[pair[1]] + 2
    control = b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)
    descriptor[second:second + 2] = descriptor[first:first + 2]
    parts["Descriptor"] = bytes(descriptor)
    duplicate = b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)
    if duplicate == control or len(duplicate) != len(control):
        raise RuntimeError("mutation changed nothing")
    return control, duplicate, pair


def main() -> int:
    control, duplicate, pair = images()
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    with empty_card_session("descriptor-duplicate-class-ref-vpcd") as (connection, scp):
        status = vpcd.load_package(scp, duplicate, AID, REFUSED)[-2:]
        print(f"TEST:TRACE duplicate classes {pair} -> {status.hex().upper()}")
        expect("a Descriptor naming one Class record twice is refused at LOAD",
               status != b"\x90\x00")
        if status == b"\x90\x00":
            vpcd.delete_object(scp, AID, True, "delete the wrongly accepted package")
        status = vpcd.load_package(scp, control, AID, REFUSED)[-2:]
        expect("control: the unmodified CAP loads", status == b"\x90\x00")
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
