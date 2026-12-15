#!/usr/bin/env python3
"""Gap G3 (docs/security/check-inventory.md): cross-package static offsets.

A client package writes and reads two short statics of a LOAD-only library
package. Both sit at non-zero static-image offsets, so a wrong byte order
for external static field offsets shows up as a wrong slot or an exception.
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

BUILD = ROOT / "build/static-offset-fixture"
LIB_AID = bytes.fromhex("A00000015100000C")
# (APDU, expected response): FIRST, SECOND, REF-is-null, outcome, SW.
CASES = (
    ("8030123406", "1234000001009000"),
    ("8031ABCD06", "1234ABCD01009000"),
    ("8030000106", "0001ABCD01009000"),
)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-static-offset-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL)
    lib_cap = BUILD / "lib-cap/staticoffset/lib/javacard/lib.cap"
    client_cap = BUILD / "client-cap/staticoffset/client/javacard/client.cap"
    failures = 0
    with empty_card_session("static-offset-vpcd") as (connection, scp):
        with ZipFile(lib_cap) as cap:
            folder = "staticoffset/lib/javacard/"
            lib_code = b"".join(
                cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                if folder + name + ".cap" in cap.namelist())
        vpcd.load_package(scp, lib_code, LIB_AID)
        code, package_aid, applets = vpcd.load_code(client_cap)
        vpcd.load_package(scp, code, package_aid)
        vpcd.install_applet(scp, package_aid, applets[0], applets[0])
        select = bytes((0x00, 0xA4, 0x04, 0x00, len(applets[0]))) + applets[0]
        response = vpcd.exchange(connection, select, "SELECT client")
        if response[-2:] != b"\x90\x00":
            raise RuntimeError(f"SELECT client failed: {response.hex().upper()}")
        for apdu, expected in CASES:
            actual = vpcd.exchange(connection, bytes.fromhex(apdu),
                                   f"static offset {apdu}").hex().upper()
            status = "PASS" if actual == expected else "FAIL"
            failures += status == "FAIL"
            print(f"TEST:{status} apdu={apdu} expected={expected} actual={actual}")
    failures += malformed_token_case(lib_cap, client_cap)
    failures += malformed_export_case(
        lib_cap, swap_export_static_fields,
        "CAPIN-01 Export static-field offsets that disagree with the Descriptor")
    failures += malformed_export_case(
        lib_cap, omit_last_export_static_field,
        "CAPIN-12 Export that omits a visible static Descriptor field")
    failures += malformed_export_case(
        lib_cap, omit_last_export_field_behind_external_kind,
        "CAPIN-12 C12R2-04 omitted Export field hidden behind an external Descriptor kind")
    print(f"TEST:SUMMARY pass={len(CASES) + 4 - failures} fail={failures}")
    return 1 if failures else 0


def mutate_external_static_tokens(code: bytes) -> tuple[bytes, int]:
    """CAPIN-11: point every external StaticFieldref at field token 0x7F,
    past the library's exported static fields."""
    mutable = bytearray(code)
    offset = mutated = 0
    while offset + 3 <= len(mutable):
        tag = mutable[offset]
        size = int.from_bytes(mutable[offset + 1:offset + 3], "big")
        if tag == 5:  # ConstantPool: u2 count, then 4-byte entries
            count = int.from_bytes(mutable[offset + 3:offset + 5], "big")
            for index in range(count):
                entry = offset + 5 + 4 * index
                if mutable[entry] == 5 and mutable[entry + 1] & 0x80:
                    mutable[entry + 3] = 0x7F
                    mutated += 1
        offset += 3 + size
    return bytes(mutable), mutated


def swap_export_static_fields(code: bytes) -> bytes:
    """CAPIN-01: swap the first two exported static-field offsets. Bounds and
    uniqueness still hold, so only the Descriptor consistency check can see it."""
    mutable = bytearray(code)
    offset = 0
    while offset + 3 <= len(mutable):
        tag = mutable[offset]
        size = int.from_bytes(mutable[offset + 1:offset + 3], "big")
        if tag == 10:  # Export: u1 classes, u2 class, u1 fields, u1 methods, u2 fields[]
            data = offset + 3
            if mutable[data] != 1 or mutable[data + 3] < 2:
                raise RuntimeError("unexpected Export layout")
            first, second = data + 5, data + 7
            mutable[first:first + 2], mutable[second:second + 2] = (
                bytes(mutable[second:second + 2]), bytes(mutable[first:first + 2]))
            return bytes(mutable)
        offset += 3 + size
    raise RuntimeError("library CAP has no Export component")


def omit_last_export_static_field(code: bytes) -> bytes:
    """CAPIN-12 C12-06: export one static field fewer. The Export and Directory
    sizes stay consistent, so only the Descriptor coverage check can see it."""
    mutable = bytearray(code)
    offset = directory = 0
    while offset + 3 <= len(mutable):
        tag = mutable[offset]
        size = int.from_bytes(mutable[offset + 1:offset + 3], "big")
        if tag == 2:
            directory = offset
        if tag == 10:
            data = offset + 3
            fields = mutable[data + 3]
            if mutable[data] != 1 or fields < 2 or directory == 0:
                raise RuntimeError("unexpected Export layout")
            mutable[data + 3] = fields - 1
            del mutable[data + 5 + 2 * (fields - 1):data + 7 + 2 * (fields - 1)]
            mutable[offset + 1:offset + 3] = (size - 2).to_bytes(2, "big")
            entry = directory + 3 + 2 * 9  # component_sizes[Export tag 10 - 1]
            current = int.from_bytes(mutable[entry:entry + 2], "big")
            mutable[entry:entry + 2] = (current - 2).to_bytes(2, "big")
            return bytes(mutable)
        offset += 3 + size
    raise RuntimeError("library CAP has no Export component")


def omit_last_export_field_behind_external_kind(code: bytes) -> bytes:
    """C12R2-04: omit the last exported static field as above, then mark its
    Descriptor field record external (reference byte 0x00 -> 0x80) so a coverage
    check that only looks at internal fields would skip it."""
    omitted = bytearray(omit_last_export_static_field(code))
    offset = 0
    while offset + 3 <= len(omitted):
        tag = omitted[offset]
        size = int.from_bytes(omitted[offset + 1:offset + 3], "big")
        if tag == 11:
            data = offset + 3
            at = data + 1  # first class record
            interfaces = omitted[at + 4]
            fields = int.from_bytes(omitted[at + 5:at + 7], "big")
            records = at + 9 + interfaces * 2
            for index in range(fields):
                record = records + index * 7
                if omitted[record] == fields - 1 and omitted[record + 1] & 0x08:
                    omitted[record + 2] = 0x80
                    return bytes(omitted)
            raise RuntimeError("no static field record with the omitted token")
        offset += 3 + size
    raise RuntimeError("library CAP has no Descriptor component")


def malformed_export_case(lib_cap: Path, mutate, label: str) -> int:
    """A library whose Export disagrees with its Descriptor is refused at LOAD;
    the valid library then loads in the same session."""
    with empty_card_session("static-offset-bad-export-vpcd") as (connection, scp):
        with ZipFile(lib_cap) as cap:
            folder = "staticoffset/lib/javacard/"
            lib_code = b"".join(
                cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                if folder + name + ".cap" in cap.namelist())
        bad = mutate(lib_code)
        if bad == lib_code:
            raise RuntimeError("Export mutation changed nothing")
        response = vpcd.load_package(scp, bad, LIB_AID, (0x9000, 0x6310, 0x6A80, 0x6F00))
        if response[-2:] == b"\x90\x00":
            print(f"TEST:FAIL {label}: LOAD accepted the mutated library")
            return 1
        vpcd.load_package(scp, lib_code, LIB_AID)
        print(f"TEST:PASS {label}: LOAD refused, then the valid library loads")
    return 0


def malformed_token_case(lib_cap: Path, client_cap: Path) -> int:
    """The mutated client must be refused at LOAD or INSTALL, or its access
    must fail without breaking the card; the unmodified client then works."""
    label = "CAPIN-11 external static field token past the export"
    with empty_card_session("static-offset-bad-token-vpcd") as (connection, scp):
        with ZipFile(lib_cap) as cap:
            folder = "staticoffset/lib/javacard/"
            lib_code = b"".join(
                cap.read(folder + name + ".cap") for name in vpcd.COMPONENTS
                if folder + name + ".cap" in cap.namelist())
        vpcd.load_package(scp, lib_code, LIB_AID)
        code, package_aid, applets = vpcd.load_code(client_cap)
        bad_code, mutated = mutate_external_static_tokens(code)
        if mutated == 0:
            raise RuntimeError("client CAP has no external StaticFieldref")
        outcome = "load-refused"
        response = vpcd.load_package(scp, bad_code, package_aid, (0x9000, 0x6310, 0x6A80))
        if response[-2:] != b"\x6a\x80":
            outcome = "install-refused"
            response = vpcd.install_applet(scp, package_aid, applets[0], applets[0],
                                           (0x9000, 0x6A80, 0x6F00))
            if response[-2:] == b"\x90\x00":
                select = bytes((0x00, 0xA4, 0x04, 0x00, len(applets[0]))) + applets[0]
                vpcd.exchange(connection, select, "SELECT mutated client")
                access = vpcd.exchange(connection, bytes.fromhex(CASES[0][0]),
                                       "mutated static access")
                if access[-2:] == b"\x90\x00":
                    print(f"TEST:FAIL {label}: access succeeded {access.hex().upper()}")
                    return 1
                outcome = f"access-{access[-2:].hex().upper()}"
            else:
                outcome = f"install-{response[-2:].hex().upper()}"
            vpcd.delete_object(scp, package_aid, True, "DELETE mutated client")
        # Control: the unmodified client works in the same session.
        vpcd.load_package(scp, code, package_aid)
        vpcd.install_applet(scp, package_aid, applets[0], applets[0])
        select = bytes((0x00, 0xA4, 0x04, 0x00, len(applets[0]))) + applets[0]
        vpcd.exchange(connection, select, "SELECT client")
        actual = vpcd.exchange(connection, bytes.fromhex(CASES[0][0]),
                               "control static access").hex().upper()
        if actual != CASES[0][1]:
            print(f"TEST:FAIL {label}: control returned {actual} after {outcome}")
            return 1
    # INSTALL's import validation (stage 9, mapped to 6F00) refuses the
    # reference before any bytecode runs; a later outcome would be a regression.
    if outcome != "install-6F00":
        print(f"TEST:FAIL {label}: expected install-6F00, got {outcome}")
        return 1
    print(f"TEST:PASS {label}: {outcome} ({mutated} refs), then the valid client works")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
