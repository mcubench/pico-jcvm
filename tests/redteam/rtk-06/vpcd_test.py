#!/usr/bin/env python3
"""Bounded LOAD-only and LOAD+INSTALL RTK-06 host structural controls."""
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/rtk-06"
LOGS = ROOT / "artifacts/logs"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

PACKAGE = bytes.fromhex("A000000151000005")
WRITER = bytes.fromhex("A00000015100000501")
ANY = tuple(range(0x6000, 0x10000))


def select(connection: socket.socket, aid: bytes, label: str) -> int:
    response = vpcd.exchange(connection, bytes([0, 0xA4, 4, 0, len(aid)]) + aid + b"\0", label)
    print(f"RTK06:{label} sw={response[-2:].hex().upper()}", flush=True)
    return int.from_bytes(response[-2:], "big")


def run(count: int, install: bool) -> None:
    mode = "load-install" if install else "load-only"
    name = f"methods-{count}-{mode}"
    memory = OUT / f"{name}.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = LOGS / f"rtk-06-{name}-emulator.log"
    code = (OUT / f"methods-{count}.bin").read_bytes()
    command = [str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"),
               "-m", str(memory), "-s", "--vpcd", "127.0.0.1:0",
               "--applet-aid", vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
               "--cap-code", str(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"),
               "--rom-mask", str(ROOT / "build/choupi-pc/flash")]
    process = None
    connection = None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        command[command.index("127.0.0.1:0")] = "127.0.0.1:%d" % listener.getsockname()[1]
        print(f"RTK06:CASE name={name} bytes={len(code)} apdu_timeout=60", flush=True)
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log,
                                       start_new_session=True)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 60, log_path, name)
            connection.settimeout(60)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            atr = vpcd.receive_message(connection)
            assert atr == bytes.fromhex("3B800181"), atr.hex()
            assert select(connection, vpcd.ISD_AID, "SELECT ISD initial") == 0x9000
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            response = vpcd.load_package(scp, code, PACKAGE, ANY)
            load_sw = int.from_bytes(response[-2:], "big")
            print(f"RTK06:LOAD name={name} sw={load_sw:04X}", flush=True)
            # An authenticated valid operation must work after every defined LOAD response.
            health = vpcd.get_status(scp, 0x20)
            print(f"RTK06:HEALTH name={name} package_status_bytes={len(health)} sw=9000", flush=True)
            if install:
                if load_sw not in (0x9000, 0x6310):
                    print(f"RTK06:INSTALL name={name} skipped=load_not_accepted", flush=True)
                else:
                    response = vpcd.install_applet(scp, PACKAGE, WRITER, WRITER, ANY)
                    install_sw = int.from_bytes(response[-2:], "big")
                    print(f"RTK06:INSTALL name={name} sw={install_sw:04X}", flush=True)
                    vpcd.get_status(scp, 0x40)
                    print(f"RTK06:HEALTH name={name} applet_status=9000", flush=True)
                    if install_sw in (0x9000, 0x6310):
                        assert select(connection, WRITER, "SELECT writer") == 0x9000
            if count == 0:
                assert load_sw in (0x9000, 0x6310), f"small control LOAD {load_sw:04X}"
                if install:
                    assert install_sw in (0x9000, 0x6310), f"small control INSTALL {install_sw:04X}"
            connection.close()
            connection = None
            process.wait(timeout=30)
            print(f"RTK06:EXIT name={name} rc={process.returncode}", flush=True)
            assert process.returncode == 0, f"emulator exit {process.returncode}"
        finally:
            if connection is not None:
                connection.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


for n, do_install in ((0, False), (0, True), (8192, False), (8192, True)):
    run(n, do_install)
print("RTK06:SUMMARY cases=4 failures=0 evidence=host-structural-only", flush=True)
