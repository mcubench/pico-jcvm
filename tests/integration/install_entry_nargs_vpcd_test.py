#!/usr/bin/env python3
"""CAPIN-12 C12R2-05: the install entry supplies three words and must refuse a
method whose declared argument count differs.

The client's install method declares nargs=3 (byte[] array, short offset, byte
length). The test rewrites that header nibble to 0, 1, 2 and 4: INSTALL must be
refused before the method runs and leave no instance; a valid INSTALL then works.
Build the max_crypto PC VM first.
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


def components(code: bytes) -> dict[int, tuple[int, int]]:
    found, offset = {}, 0
    while offset + 3 <= len(code):
        size = int.from_bytes(code[offset + 1:offset + 3], "big")
        found[code[offset]] = (offset + 3, size)
        offset += 3 + size
    return found


def with_install_nargs(code: bytes, nargs: int) -> tuple[bytes, int]:
    """Rewrite the install method's declared nargs; return the image and the old value."""
    parts = components(code)
    applet, _ = parts[3]
    aid_length = code[applet + 1]
    install_offset = int.from_bytes(
        code[applet + 2 + aid_length:applet + 4 + aid_length], "big")
    method, _ = parts[7]
    header = method + install_offset  # offset into the component's info item
    mutated = bytearray(code)
    if code[header] & 0x80:
        # Extended header: flags, max_stack, nargs, max_locals are separate bytes.
        old = code[header + 2]
        mutated[header + 2] = nargs
        mutated[header + 3] = max(code[header + 3], nargs)
    else:
        # Compact header: nargs is the high nibble of byte 1, max_locals the low one.
        old = code[header + 1] >> 4
        mutated[header + 1] = (nargs << 4) | max(code[header + 1] & 0x0F, nargs)
    return bytes(mutated), old


def selftest() -> int:
    """Identity and rewrite round trips of with_install_nargs for both header forms."""
    ok = True
    for name, header in (("compact", bytes([0x00, 0x33])),
                         ("extended", bytes([0x80, 0x00, 0x03, 0x03]))):
        applet = bytes([1, 1, 0xA0, 0x00, 0x01])  # count, aid_length, aid, install_offset
        method = bytes([0]) + header + b"\x7a"  # handler_count, header, a body byte
        code = (b"\x03" + len(applet).to_bytes(2, "big") + applet
                + b"\x07" + len(method).to_bytes(2, "big") + method)
        same, old = with_install_nargs(code, 3)
        two, old2 = with_install_nargs(code, 2)
        again, back = with_install_nargs(two, 3)
        good = old == 3 and same == code and old2 == 3 and two != code \
            and with_install_nargs(two, 2)[1] == 2 and back == 2 and again == code
        print(f"TEST:{'PASS' if good else 'FAIL'} install_nargs_identity_{name}", flush=True)
        ok &= good
    return 0 if ok else 1


def main() -> int:
    if selftest():
        return 1
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client_code, client_aid, applets = vpcd.load_code(
        BUILD / "client-cap/lostatic/client/javacard/client.cap")
    _, original = with_install_nargs(client_code, 3)
    if original != 3:
        raise RuntimeError(f"fixture install method declares nargs={original}, expected 3")
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    with empty_card_session("install-entry-nargs-vpcd") as (connection, scp):
        vpcd.load_package(scp, tables_code_for(None), TABLES_AID)
        for nargs in (0, 1, 2, 4):
            bad, _ = with_install_nargs(client_code, nargs)
            vpcd.load_package(scp, bad, client_aid)
            try:
                vpcd.install_applet(scp, client_aid, applets[0], applets[0], REFUSED)
                refused = True
            except RuntimeError as error:  # 9000 is outside the refusal list
                print(f"TEST:TRACE nargs={nargs}: {error}")
                refused = False
            expect(f"INSTALL with a declared nargs={nargs} install method is refused", refused)
            if not refused:
                vpcd.delete_object(scp, applets[0], False, "delete wrongly accepted instance")
            vpcd.delete_object(scp, client_aid, True, "delete mutated client")
        vpcd.load_package(scp, client_code, client_aid)
        vpcd.install_applet(scp, client_aid, applets[0], applets[0])
        expect("a valid INSTALL (nargs=3) still succeeds after the refusals", True)
    print(f"TEST:SUMMARY fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
