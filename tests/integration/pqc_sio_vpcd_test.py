#!/usr/bin/env python3
"""FW-25: a PQC TRANSIENT_DESELECT key owned by a service applet is refused
when the service is called over SIO while another applet (the client) is
selected. Uses the PQC SIO fixture (tools/build-pqc-sio-fixture) on the PC
emulator through VPCD; needs a PQC-enabled (max_crypto) PC build."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import sio_cross_aid_vpcd_test as sio  # noqa: E402

CLIENT_APPLET = bytes.fromhex("A00000015100050301")


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    subprocess.run([str(ROOT / "tools/build-pqc-sio-fixture")], cwd=ROOT,
                   check=True, timeout=300)
    build = ROOT / "build/pqc-sio-fixture"
    contract = sio.cap_components(build / "contract-out/pqcsio/contract/javacard/contract.cap")
    service = sio.cap_components(build / "service-out/pqcsio/service/javacard/service.cap")
    client = sio.cap_components(build / "client-out/pqcsio/client/javacard/client.cap")
    emulator = ROOT / "build/choupi-pc/choupi"
    rom_mask = ROOT / "build/choupi-pc/flash"
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    started = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    memory = build / "pqc-sio-vpcd.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / f"artifacts/logs/pqc-sio-vpcd-{started}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid",
                   vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63", "--cap-code",
                   str(dummy), "--rom-mask", str(rom_mask)]
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path, "PQC SIO")
            connection.settimeout(120)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            vpcd.receive_message(connection)
            if vpcd.exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")[-2:] != b"\x90\x00":
                raise RuntimeError("SELECT ISD failed")
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            vpcd.load_package(scp, contract[0], contract[1])
            sio.install(scp, service)
            sio.install(scp, client)
            print("TEST:PASS installed PQC SIO contract, service and client")
            select = bytes((0x00, 0xA4, 0x04, 0x00, len(CLIENT_APPLET))) + CLIENT_APPLET
            if vpcd.exchange(connection, select, "SELECT PQC client")[-2:] != b"\x90\x00":
                raise RuntimeError("SELECT PQC client failed")
            response = vpcd.exchange(connection, bytes.fromhex("8010000000"),
                                     "service uses its PQC deselect key")
            if response != bytes.fromhex("75019000"):
                raise RuntimeError("PQC TRANSIENT_DESELECT key used from a non-selected "
                                   f"context returned {response.hex().upper()}, expected 75019000")
            print("TEST:PASS FW-25: PQC TRANSIENT_DESELECT key refused outside the selected context")
            print("TEST:SUMMARY pass=2 fail=0")
            return 0
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"TEST:FAIL {exc}", file=sys.stderr)
        raise SystemExit(1)
