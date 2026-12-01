#!/usr/bin/env python3
"""LIBRARY-EMPTY-METHOD-LOAD: GP LOAD accepts a valid library CAP whose only
member is an interface, so its Method component holds no methods, and the
package can then be deleted. Runs the PC emulator (build/choupi-pc) via VPCD."""
from __future__ import annotations

import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import sio_cross_aid_vpcd_test as sio  # noqa: E402


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    subprocess.run([str(ROOT / "tools/build-interface-only-library-fixture")],
                   cwd=ROOT, check=True, timeout=300)
    build = ROOT / "build/interface-only-library"
    code, package_aid, applets = sio.cap_components(build / "out/ifonly/javacard/ifonly.cap")
    if applets:
        raise RuntimeError("fixture unexpectedly has an applet")
    started = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    memory = build / "vpcd.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / f"artifacts/logs/interface-only-library-vpcd-{started}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"),
                   "-m", str(memory), "-s", "--vpcd", f"{host}:{port}",
                   "--applet-aid", vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
                   "--cap-code", str(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"),
                   "--rom-mask", str(ROOT / "build/choupi-pc/flash")]
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path, "interface-only")
            connection.settimeout(120)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            vpcd.receive_message(connection)
            if vpcd.exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")[-2:] != b"\x90\x00":
                raise RuntimeError("SELECT ISD failed")
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            vpcd.load_package(scp, code, package_aid)
            print("TEST:PASS LOAD accepts an interface-only library (empty Method component)")
            vpcd.delete_object(scp, package_aid, False, "DELETE interface-only library")
            print("TEST:PASS interface-only library package deleted")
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
