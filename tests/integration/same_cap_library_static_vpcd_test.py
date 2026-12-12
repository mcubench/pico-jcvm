#!/usr/bin/env python3
"""REV6-A1: sibling applets of one package share an array through a library static.

Java Card contexts are per package, so an array that one applet stores in the
library static sio.contract.Registry.slot stays readable and writable by its
sibling, in both directions and after a card reset. The same reader compiled
into another package is the control: it must get SecurityException (7101).
Last, an applet whose install() stores its own array there and then fails
must leave the previous value in place (rolled-back install).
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
import sio_cross_aid_vpcd_test as sio  # noqa: E402

CONTRACT_CAP = ROOT / "build/review-20261207-rtk01/caps/contract-cap/sio/contract/javacard/contract.cap"
FIXTURE_CAP = ROOT / "build/same-cap-library-static-fixture/cap/libsib/javacard/libsib.cap"
WRITER = bytes.fromhex("A00000015100000801")
READER = bytes.fromhex("A00000015100000802")
FAILING = bytes.fromhex("A00000015100000803")
FOREIGN_CAP = ROOT / "build/same-cap-library-static-fixture/cap/libforeign/javacard/libforeign.cap"
FOREIGN = bytes.fromhex("A00000015100000901")

# The card answers 6A80 for any failure at install stage 5, including static
# setup before install() runs. Only 6A80 counts, and the emulator log must show
# a VM status from install() itself (daily review 2026-12-12 #7).
FAILED_INSTALL_STATUSES = (0x6A80,)

# (applet, APDU, expected response, description)
STEPS = (
    (WRITER, "8010112200", "019000", "writer stores its array {11,22} in the library static"),
    (READER, "8020330000", "11229000", "sibling reader reads the writer's array and writes 33"),
    (WRITER, "8020440000", "33229000", "writer observes the sibling's write"),
    (READER, "8010556600", "019000", "reader stores its own array {55,66}"),
    (WRITER, "8020000000", "55669000", "writer reads the reader's array and writes 00"),
    ("reset", "", "", "card reset"),
    (READER, "8020770000", "00669000", "after reset the reader still uses the shared array"),
    (FOREIGN, "8020880000", "7101", "control: the same reader in another package is denied"),
    (READER, "8020000000", "77669000", "the denied access changed nothing"),
    ("failing-install", "", "", "install() stores {EE,01} in the library static and fails"),
    (READER, "8030000000", "0100669000", "the failed install left the previous value {00,66}"),
)


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-same-cap-library-static-fixture")], cwd=ROOT,
                   check=True, timeout=300, stdout=subprocess.DEVNULL)
    vpcd.ensure_algtest_load_code(ROOT)
    library_code, library_aid, _ = sio.cap_components(CONTRACT_CAP)
    code, package_aid, applets = vpcd.load_code(FIXTURE_CAP)
    foreign_code, foreign_package, foreign_applets = vpcd.load_code(FOREIGN_CAP)
    if applets != [WRITER, READER, FAILING] or foreign_applets != [FOREIGN]:
        raise RuntimeError(f"unexpected fixture applets {[a.hex() for a in applets + foreign_applets]}")

    build = ROOT / "build/same-cap-library-static-fixture"
    memory = build / "vpcd.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = ROOT / f"artifacts/logs/same-cap-library-static-vpcd-{stamp}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [
            str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"), "-m", str(memory), "-s",
            "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
            "--package-id", "63", "--cap-code", str(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"),
            "--rom-mask", str(ROOT / "build/choupi-pc/flash"),
        ]
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log, start_new_session=True)
        connection = None
        passed = 0
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 45, log_path, "library-static sibling")
            connection.settimeout(30)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            vpcd.receive_message(connection)
            if vpcd.exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")[-2:] != b"\x90\x00":
                raise RuntimeError("SELECT ISD failed")
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            vpcd.load_package(scp, library_code, library_aid)
            vpcd.load_package(scp, code, package_aid)
            vpcd.install_applet(scp, package_aid, WRITER, WRITER)
            vpcd.install_applet(scp, package_aid, READER, READER)
            vpcd.load_package(scp, foreign_code, foreign_package)
            vpcd.install_applet(scp, foreign_package, FOREIGN, FOREIGN)
            for applet, apdu, expected, description in STEPS:
                if applet == "reset":
                    vpcd.send_message(connection, b"\x02")
                    vpcd.send_message(connection, b"\x04")
                    vpcd.receive_message(connection)
                    continue
                if applet == "failing-install":
                    if vpcd.exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")[-2:] != b"\x90\x00":
                        raise RuntimeError("SELECT ISD failed")
                    scp = vpcd.Scp03(connection)
                    scp.authenticate()
                    response = vpcd.install_applet(scp, package_aid, FAILING, FAILING,
                                                   expected_statuses=FAILED_INSTALL_STATUSES)
                    failures = re.findall(r"VPCD:INSTALL_FAIL stage=(\d+) sw=(\w{4}) vm=(\w{4})",
                                          log_path.read_text(errors="replace"))
                    if not failures or failures[-1][:2] != ("5", "6A80") or \
                            failures[-1][2] in ("0000", "9000"):
                        raise RuntimeError(f"INSTALL did not fail inside install(): {failures[-1:]}")
                    print(f"TEST:PASS {description}: INSTALL {response[-2:].hex().upper()}")
                    continue
                select = bytes((0x00, 0xA4, 0x04, 0x00, len(applet))) + applet
                if vpcd.exchange(connection, select, "SELECT")[-2:] != b"\x90\x00":
                    raise RuntimeError(f"SELECT {applet.hex()} failed")
                actual = vpcd.exchange(connection, bytes.fromhex(apdu), description).hex().upper()
                if actual != expected:
                    print(f"TEST:FAIL {description}: {actual}, expected {expected} (7101 = SecurityException)")
                    print(f"TEST:SUMMARY pass={passed} fail=1 log={log_path}")
                    return 1
                passed += 1
                print(f"TEST:PASS {description}")
        finally:
            if connection is not None:
                connection.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
    print(f"TEST:SUMMARY pass={passed} fail=0 log={log_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
