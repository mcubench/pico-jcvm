#!/usr/bin/env python3
"""H1 follow-up (daily review 2026-12-17, INV-07/15): an object-deletion
request made in install() must survive the INSTALL context and be serviced.

install() leaves four unreachable 64-byte persistent arrays and requests
deletion. After SELECT and one process() APDU the emulator log must show an
applet-requested deletion pass for the installed owner that erased at least
one applet record. Before the fix the request died with the INSTALL context
and no pass ran.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

PACKAGE_AID = bytes.fromhex("A00000015100000072")
APPLET_AID = bytes.fromhex("A0000001510000007201")
CONNECT_TIMEOUT = float(os.environ.get("INSTALL_DELETION_CONNECT_TIMEOUT_S", "45"))
APDU_TIMEOUT = float(os.environ.get("INSTALL_DELETION_APDU_TIMEOUT_S", "30"))
PASS_LINE = re.compile(
    r"^OBJECT_DELETION: package=(\d+) owner=(\d+) applet_result=0 "
    r"package_result=\d+ erased_applet=(\d+) erased_package=(\d+)",
    re.MULTILINE)


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    subprocess.run([str(ROOT / "tools/build-install-deletion-fixture")],
                   cwd=ROOT, check=True, timeout=180)
    cap_path = ROOT / "build/install-deletion-fixture/output/install-deletion-fixture.cap"
    code, package_aid, applet_aids = vpcd.load_code(cap_path)
    if package_aid != PACKAGE_AID or applet_aids != [APPLET_AID]:
        raise RuntimeError(
            f"fixture AIDs differ: package={package_aid.hex().upper()} "
            f"applets={[aid.hex().upper() for aid in applet_aids]}")

    emulator = ROOT / "build/choupi-pc/choupi"
    rom_mask = ROOT / "build/choupi-pc/flash"
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    for required in (emulator, rom_mask, dummy):
        if not required.is_file():
            raise RuntimeError(f"required PC build artifact missing: {required}")

    started = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    build = ROOT / "build/install-deletion-fixture"
    memory = build / "install-deletion-vpcd.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / f"artifacts/logs/install-deletion-vpcd-{started}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    failures = 0
    install_offset = 0

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [
            str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
            "--vpcd", f"{host}:{port}", "--applet-aid",
            vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63", "--cap-code",
            str(dummy), "--rom-mask", str(rom_mask),
        ]
        child_env = os.environ.copy()
        child_env["PICO_JCVM_TEST_OBJECT_DELETION"] = "1"
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log,
                                       stderr=log, start_new_session=True,
                                       env=child_env)
        connection = None
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, CONNECT_TIMEOUT,
                                              log_path, "install deletion")
            connection.settimeout(APDU_TIMEOUT)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            if vpcd.receive_message(connection) != bytes.fromhex("3B800181"):
                raise RuntimeError("unexpected VPCD ATR")
            response = vpcd.exchange(connection, bytes.fromhex("00A4040000"),
                                     "SELECT ISD")
            if response[-2:] != b"\x90\x00":
                raise RuntimeError(f"SELECT ISD failed: {response.hex().upper()}")
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            vpcd.load_package(scp, code, package_aid)
            install_offset = len(log_path.read_bytes())
            vpcd.install_applet(scp, package_aid, APPLET_AID, APPLET_AID)
            print("TEST:PASS install() requested deletion after leaving garbage")
            select = bytes((0x00, 0xA4, 0x04, 0x00, len(APPLET_AID))) + APPLET_AID + b"\x00"
            response = vpcd.exchange(connection, select, "SELECT applet")
            if response[-2:] != b"\x90\x00":
                raise RuntimeError(f"SELECT applet failed: {response.hex().upper()}")
            for index in range(3):
                response = vpcd.exchange(connection, bytes.fromhex("8001000000"),
                                         f"process APDU {index + 1}")
                if response != bytes.fromhex("019000"):
                    print(f"TEST:FAIL process APDU {index + 1} answered "
                          f"{response.hex().upper()}, expected 019000")
                    failures += 1
            if failures == 0:
                print("TEST:PASS the applet answers after install")
        finally:
            if connection is not None:
                connection.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    text = log_path.read_bytes()[install_offset:].decode(errors="replace")
    passes = PASS_LINE.findall(text)
    erased = [p for p in passes if int(p[2]) + int(p[3]) > 0]
    print(f"INSTALL_DELETION_VPCD:PASSES count={len(passes)} erasing={len(erased)} "
          f"lines={passes}")
    if not erased:
        print("TEST:FAIL the install-time deletion request was not serviced "
              "(no erasing OBJECT_DELETION pass after INSTALL)")
        failures += 1
    else:
        print("TEST:PASS the install-time deletion request erased "
              f"{sum(int(p[2]) + int(p[3]) for p in erased)} records")
    print(f"TEST:LOG {log_path.relative_to(ROOT)}")
    print(f"TEST:SUMMARY result={'fail' if failures else 'pass'} failures={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
