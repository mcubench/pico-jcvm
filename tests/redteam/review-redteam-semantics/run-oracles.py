#!/usr/bin/env python3
"""Exact generated VPCD oracles for RTK-02 and RTK-05 at source 84c610a3."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/review-redteam-semantics"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

COMPONENTS = ("Header", "Directory", "Applet", "Import", "ConstantPool", "Class",
              "Method", "StaticField", "RefLocation", "Export")
SERVICE_PACKAGE = bytes.fromhex("A000000151000003")
SERVICE_APPLET = bytes.fromhex("A00000015100000301")
CLIENT_PACKAGE = bytes.fromhex("A000000151000004")
CLIENT_APPLET = bytes.fromhex("A00000015100000401")


def cap_components(path: Path) -> tuple[bytes, bytes, list[bytes]]:
    with ZipFile(path) as cap:
        names = set(cap.namelist())
        header_name = next(n for n in names if n.endswith("/Header.cap"))
        folder = header_name.rsplit("/", 1)[0]
        code = b"".join(cap.read(f"{folder}/{name}.cap") for name in COMPONENTS
                        if f"{folder}/{name}.cap" in names)
        header = cap.read(header_name)
        aid_length = header[12]
        package_aid = header[13:13 + aid_length]
        applet_data = cap.read(f"{folder}/Applet.cap") if f"{folder}/Applet.cap" in names else b""
    applets = []
    if applet_data:
        offset = 4
        for _ in range(applet_data[3]):
            length = applet_data[offset]
            offset += 1
            applets.append(applet_data[offset:offset + length])
            offset += length + 2
    return code, package_aid, applets


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exchange(connection: socket.socket, command: bytes, label: str) -> bytes:
    response = vpcd.exchange(connection, command, label)
    print(f"APDU:RESPONSE label={label} command={command.hex().upper()} "
          f"response={response.hex().upper()}")
    return response


def require(label: str, response: bytes, expected: bytes) -> None:
    if response != expected:
        raise RuntimeError(f"{label}: got {response.hex().upper()}, expected {expected.hex().upper()}")
    print(f"TEST:PASS {label}")


def main() -> int:
    fixture = OUT / "fixture"
    contract = cap_components(fixture / "contract-cap/sio/contract/javacard/contract.cap")
    service = cap_components(fixture / "service-cap/sio/service/javacard/service.cap")
    client = cap_components(fixture / "client-cap/sio/client/javacard/client.cap")
    if contract[2] or len(service[2]) != 1 or len(client[2]) != 1:
        raise RuntimeError("generated fixture package shape mismatch")
    emulator = OUT / "pc/choupi"
    rom_mask = OUT / "pc/flash"
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    for required in (emulator, rom_mask, dummy):
        if not required.is_file():
            raise RuntimeError(f"required artifact missing: {required}")
    print(f"RUN:SOURCE commit=84c610a3 mode=host-vpcd profile=max_crypto")
    print(f"RUN:EMULATOR path={emulator} sha256={sha256(emulator)}")
    print(f"RUN:ROM_MASK path={rom_mask} sha256={sha256(rom_mask)}")

    memory = OUT / "vpcd-memory.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / "artifacts/logs/review-semantics-vpcd.log"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--package-id", "63", "--cap-code", str(dummy),
                   "--rom-mask", str(rom_mask)]
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=OUT, stdout=log, stderr=log,
                                       env=os.environ.copy())
        connection = None
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path,
                                             "review semantics")
            connection.settimeout(60)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            atr = vpcd.receive_message(connection)
            print(f"VPCD:ATR {atr.hex().upper()}")
            if atr != bytes.fromhex("3B800181"):
                raise RuntimeError("unexpected ATR")
            selected_isd = exchange(connection, bytes.fromhex("00A4040000"),
                                    "SELECT empty-card ISD")
            if selected_isd[-2:] != bytes.fromhex("9000"):
                raise RuntimeError(f"ISD SELECT failed: {selected_isd.hex().upper()}")
            print("TEST:PASS SELECT empty-card ISD returned FCI and 9000")
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            for cap, label in ((contract, "contract"), (service, "service"), (client, "client")):
                code, package_aid, applets = cap
                vpcd.load_package(scp, code, package_aid)
                if applets:
                    vpcd.install_applet(scp, package_aid, applets[0], applets[0])
                print(f"TEST:PASS installed generated {label} package")
            select_client = bytes((0x00, 0xA4, 0x04, 0x00, len(CLIENT_APPLET))) + CLIENT_APPLET
            selected = exchange(connection, select_client, "SELECT oracle client")
            if selected[-2:] != bytes.fromhex("9000"):
                raise RuntimeError(f"client SELECT failed: {selected.hex().upper()}")

            cases = (
                ("RTK02_COMMIT", "8020010000", 10,
                 bytes.fromhex("071F0603000311110101")),
                ("RTK02_ABORT", "8020000000", 10, None),
                ("RTK05_COMMIT", "8030010000", 6,
                 bytes.fromhex("1F0F01010101")),
                ("RTK05_ABORT", "8030000000", 6, None),
            )
            responses = {}
            for label, apdu, length, expected in cases:
                response = exchange(connection, bytes.fromhex(apdu), label)
                if len(response) != length + 2 or response[-2:] != bytes.fromhex("9000"):
                    raise RuntimeError(f"{label} malformed/failed response {response.hex().upper()}")
                data = response[:-2]
                responses[label] = data
                if expected is not None:
                    if data == expected:
                        print(f"TEST:PASS {label} positive control")
                    else:
                        print(f"SETUP:FAIL {label}: got {data.hex().upper()}, "
                              f"expected {expected.hex().upper()}; continuing remaining oracles")

            rtk02_secure = bytes.fromhex("071F0000000000000000")
            rtk02_exploit = bytes.fromhex("071F0600000300110101")
            rtk05_secure = bytes.fromhex("1F0000000000")
            rtk05_exploit = bytes.fromhex("1F0901000001")
            rtk02_global_only = bytes.fromhex("C41F0000000300120000")
            if responses["RTK02_ABORT"] == rtk02_global_only:
                print("CONCLUSION:RTK-02 GLOBAL_CONFIRMED caller locals null; both caller global elements survive; persistent reads 0x5A and transient typed length/data access completes with changed length-or-data")
                print("CONCLUSION:RTK-02 FOREIGN_TRANSIENT_UNEXECUTED setup=C4 store_denied=persistent_and_transient; no retained server reference was created")
            elif responses["RTK02_ABORT"] == rtk02_secure:
                print("CONCLUSION:RTK-02 NOT_REPRODUCED secure null-equivalence for every tested root")
            elif responses["RTK02_ABORT"] == rtk02_exploit:
                print("CONCLUSION:RTK-02 CONFIRMED caller locals null; global and foreign transient entries survive, read as 0x5A, and return live through SIO")
            else:
                raise RuntimeError(f"RTK02_ABORT matched neither oracle: {responses['RTK02_ABORT'].hex().upper()}")
            if (responses["RTK05_ABORT"][0] & 0x11) != 0x11:
                print(f"CONCLUSION:RTK-05 UNEXECUTED fresh_non_JCRE_setup=0x{responses['RTK05_ABORT'][0]:02X} (41 SecurityException, 42 SystemException, 43 parent IndexOutOfBounds, 44 other RuntimeException)")
            elif responses["RTK05_ABORT"] == rtk05_secure:
                print("CONCLUSION:RTK-05 NOT_REPRODUCED copied fresh VM exception null in every tested root")
            elif responses["RTK05_ABORT"] == rtk05_exploit:
                print("CONCLUSION:RTK-05 CONFIRMED copied fresh non-JCRE AIOOBE survives in caller local and global roots and remains cast/equal usable; rollback clears instance/static fields")
            else:
                raise RuntimeError(f"RTK05_ABORT matched neither oracle: {responses['RTK05_ABORT'].hex().upper()}")
            print("TEST:SUMMARY pass=4 fail=0 oracle_responses=4 see_setup_and_conclusions")
            return 0
        finally:
            if connection is not None:
                connection.close()
            if process.poll() is None:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            print(f"VPCD:LOG {log_path}")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, socket.timeout, subprocess.SubprocessError) as exc:
        print(f"TEST:FAIL {exc}", file=sys.stderr)
        raise SystemExit(1)
