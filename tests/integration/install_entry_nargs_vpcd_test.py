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
    at = header + (2 if code[header] & 0x80 else 1)  # extended header: byte 2 holds nargs
    old = code[at] >> 4
    mutated = bytearray(code)
    # nargs is the high nibble; keep max_locals able to hold the arguments.
    locals_ = max(code[at] & 0x0F, nargs)
    mutated[at] = (nargs << 4) | locals_
    return bytes(mutated), old


def main() -> int:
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
