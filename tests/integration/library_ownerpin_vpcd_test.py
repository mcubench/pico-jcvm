#!/usr/bin/env python3
"""DR-20261222-L1 / R042-1-1: native OwnerPIN re-entry must reach the
validated-flag overrides of an OwnerPIN subclass in an uploaded library, also
when the receiver is an applet subclass of that library class, and an applet
override below a library class without overrides. Runs the PC emulator
(build/choupi-pc) via VPCD."""
from __future__ import annotations

import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import rmi_external_interface_vpcd_test as rmi  # noqa: E402

APPLET_AID = bytes.fromhex("A00000015100080201")
# update, check(bad), check(good), isValidated unarmed, armed, after reset.
POLICY_FLAGS = bytes((0, 1, 0, 1, 0))


def command(connection: socket.socket, ins: int, label: str) -> bytes:
    response = vpcd.exchange(connection, bytes((0x80, ins, 0, 0, 0)), label)
    if response[-2:] != b"\x90\x00":
        raise RuntimeError(f"{label}: status {response[-2:].hex().upper()}")
    return response[:-2]


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    subprocess.run([str(ROOT / "tools/build-library-ownerpin-fixture")],
                   cwd=ROOT, check=True, timeout=300)
    build = ROOT / "build/library-ownerpin-fixture"
    lib_code, lib_aid, _ = rmi.cap_components(
        build / "lib-cap/libpin/javacard/libpin.cap", include_export=True)
    app_code, app_aid, applets = vpcd.load_code(
        build / "app-cap/libapp/javacard/libapp.cap")
    if applets != [APPLET_AID]:
        raise RuntimeError(f"unexpected applet AIDs {applets}")
    started = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    memory = build / "vpcd.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / f"artifacts/logs/library-ownerpin-vpcd-{started}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    passed = failed = 0

    def check(condition: bool, label: str, detail: str) -> None:
        nonlocal passed, failed
        if condition:
            passed += 1
            print(f"TEST:PASS {label}")
        else:
            failed += 1
            print(f"TEST:FAIL {label}: {detail}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        emulator = [str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"),
                    "-m", str(memory), "-s", "--vpcd", f"{host}:{port}",
                    "--applet-aid", vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
                    "--cap-code",
                    str(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"),
                    "--rom-mask", str(ROOT / "build/choupi-pc/flash")]
        with log_path.open("wb") as log:
            process = subprocess.Popen(emulator, cwd=ROOT, stdout=log, stderr=log)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path,
                                             "library-ownerpin")
            connection.settimeout(120)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            vpcd.receive_message(connection)
            if vpcd.exchange(connection, bytes.fromhex("00A4040000"),
                             "SELECT ISD")[-2:] != b"\x90\x00":
                raise RuntimeError("SELECT ISD failed")
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            vpcd.load_package(scp, lib_code, lib_aid)
            vpcd.load_package(scp, app_code, app_aid)
            vpcd.install_applet(scp, app_aid, APPLET_AID, APPLET_AID)
            print("TEST:PASS library and applet packages load and install")
            passed += 1
            selected = vpcd.exchange(
                connection, b"\x00\xA4\x04\x00" + vpcd.lv(APPLET_AID), "SELECT")
            if selected[-2:] != b"\x90\x00":
                raise RuntimeError(f"SELECT applet {selected.hex().upper()}")

            data = command(connection, 1, "INS 01 policy scenario")
            direct, applet = data[:8], data[8:16]
            check(direct[:5] == POLICY_FLAGS and direct[7] == 3,
                  "library PIN used directly follows its validated-flag policy",
                  f"got {direct.hex()}")
            check(applet == direct,
                  "applet subclass of the library PIN reaches the library overrides",
                  f"applet {applet.hex()} != direct {direct.hex()}")

            data = command(connection, 2, "INS 02 applet override")
            check(data[0] == 1 and data[1] == 0 and data[2] >= 1 and
                  data[3] >= 1 and data[4] == 1,
                  "applet override below a library class without overrides is used",
                  f"got {data.hex()} (check, isValidated, gets, sets, mine)")

            data = command(connection, 3, "INS 03 throwing overrides")
            expected = bytes((0x82, 3, 0x81))
            check(data[:3] == expected,
                  "library override exceptions propagate (direct)",
                  f"got {data[:3].hex()}")
            check(data[3:6] == expected,
                  "library override exceptions propagate (applet subclass)",
                  f"got {data[3:6].hex()}")
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
    print(f"TEST:SUMMARY pass={passed} fail={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"TEST:FAIL {exc}", file=sys.stderr)
        raise SystemExit(1)
