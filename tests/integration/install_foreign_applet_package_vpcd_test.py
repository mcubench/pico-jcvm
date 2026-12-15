#!/usr/bin/env python3
"""CAPIN-12 C12-03: INSTALL refuses an applet registered from another package.

Package P's install() calls a public method of imported package Q that
registers a Q-defined applet. The registered object's defining package (Q)
differs from the installing package (P), so INSTALL must fail and leave no
trace. Control: P and Q delete cleanly after the refusal. Build the max_crypto PC VM first.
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

BUILD = ROOT / "build/foreign-applet-fixture"
REFUSED = (0x6A80, 0x6985, 0x6A88, 0x6F00, 0x6A84, 0x6A86)


def with_export(cap_path: Path) -> bytes:
    """Q's CAP plus an Export component built from its own Descriptor.

    The converter exports nothing for an applet package, so P could not link to
    Q. Export class 0 lists every public or protected static method and
    constructor under its Descriptor token, as the abstract export stub does."""
    folder = "foreignapplet/lib/javacard/"
    with ZipFile(cap_path) as cap:
        parts = {name: cap.read(folder + name + ".cap")
                 for name in vpcd.COMPONENTS if folder + name + ".cap" in cap.namelist()}
    descriptor = parts["Descriptor"][3:]
    if descriptor[0] != 1:
        raise RuntimeError("expected one class in Q")
    interfaces = descriptor[5]
    fields = int.from_bytes(descriptor[6:8], "big")
    methods = int.from_bytes(descriptor[8:10], "big")
    class_ref = int.from_bytes(descriptor[3:5], "big")
    record = 10 + interfaces * 2 + fields * 7
    offsets: dict[int, int] = {}
    for index in range(methods):
        entry = descriptor[record + index * 12:record + index * 12 + 12]
        if entry[1] & 0x88 and entry[1] & 0x05:  # static or constructor, public or protected
            offsets[entry[0]] = int.from_bytes(entry[2:4], "big")
    if sorted(offsets) != list(range(len(offsets))):
        raise RuntimeError(f"unexpected static method tokens {sorted(offsets)}")
    body = bytes((1,)) + class_ref.to_bytes(2, "big") + bytes((0, len(offsets)))
    body += b"".join(offsets[token].to_bytes(2, "big") for token in sorted(offsets))
    parts["Export"] = bytes((10,)) + len(body).to_bytes(2, "big") + body
    # An applet package may export only Shareable interfaces, so LOAD refuses
    # this class there. Drop the Applet component to make Q a library package,
    # which the converter would not allow to hold a concrete Applet subclass.
    del parts["Applet"]
    header = bytearray(parts["Header"])
    header[9] = (header[9] | 0x02) & ~0x04  # ACC_EXPORT on, ACC_APPLET off
    parts["Header"] = bytes(header)
    directory = bytearray(parts["Directory"])
    entry = 3 + 2 * 9  # component_sizes[Export tag 10 - 1]
    directory[entry:entry + 2] = len(body).to_bytes(2, "big")
    directory[3 + 2 * 2:3 + 2 * 2 + 2] = bytes(2)  # Applet size 0
    directory[3 + 2 * 11 + 7] = 0  # applet_count
    parts["Directory"] = bytes(directory)
    return b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-foreign-applet-fixture")],
                   cwd=ROOT, check=True, timeout=300, stdout=subprocess.DEVNULL)
    q_cap = BUILD / "lib-cap/foreignapplet/lib/javacard/lib.cap"
    _, q_aid, q_applets = vpcd.load_code(q_cap)
    q_code = with_export(q_cap)
    p_code, p_aid, p_applets = vpcd.load_code(
        BUILD / "client-cap/foreignapplet/client/javacard/client.cap")
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    def attempt(label: str, action) -> bool:
        try:
            action()
            return True
        except Exception as error:
            print(f"TEST:TRACE {label}: {error}")
            return False

    with empty_card_session("foreign-applet-vpcd") as (connection, scp):
        vpcd.load_package(scp, q_code, q_aid)
        vpcd.load_package(scp, p_code, p_aid)
        refusal = []
        # The helper raises on a status outside the list, so an accepted
        # INSTALL (9000) raises and counts as the failure.
        expect("P's install() registering Q's applet is refused",
               attempt("P install", lambda: refusal.append(vpcd.install_applet(
                   scp, p_aid, p_applets[0], p_applets[0], REFUSED))))
        print(f"TEST:TRACE P install status {refusal[0][-2:].hex().upper()}"
              if refusal else "TEST:TRACE P install accepted")
        expect("the refusal left no instance to delete",
               attempt("delete P instance", lambda: vpcd.delete_object(
                   scp, p_applets[0], False, "delete P instance",
                   (0x6A88, 0x6A80, 0x6985))))
        expect("P deletes cleanly", attempt("delete P", lambda: vpcd.delete_object(
            scp, p_aid, True, "delete P")))
        expect("Q deletes cleanly", attempt("delete Q", lambda: vpcd.delete_object(
            scp, q_aid, True, "delete Q")))
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
