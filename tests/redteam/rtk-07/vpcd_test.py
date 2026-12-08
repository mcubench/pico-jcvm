#!/usr/bin/env python3
"""Single bounded RTK-07 pair/restart control on the current PC build."""
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/rtk-07"
LOGS = ROOT / "artifacts/logs"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

A = bytes.fromhex("A000000151070101")
B = bytes.fromhex("A000000151070102")
NINTH = bytes.fromhex("A000000151000601")
ANY = tuple(range(0x6000, 0x10000))


def delete(scp: vpcd.Scp03, aid: bytes, related: bool, phase: str) -> int:
    response = vpcd.delete_object(scp, aid, related, f"DELETE {phase} {aid.hex()} P2={0x80 if related else 0:02X}", ANY)
    sw = int.from_bytes(response[-2:], "big")
    print(f"RTK07:DELETE phase={phase} aid={aid.hex().upper()} p2={0x80 if related else 0:02X} sw={sw:04X}", flush=True)
    return sw


def package_status(scp: vpcd.Scp03, phase: str) -> bytes:
    data = vpcd.get_status(scp, 0x20)
    print(f"RTK07:STATUS phase={phase} A_count={data.count(A)} B_count={data.count(B)} "
          f"ninth_count={data.count(NINTH)} bytes={len(data)} sw=9000", flush=True)
    return data


def command_for(memory: Path, port: int) -> list[str]:
    return [str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"),
            "-m", str(memory), "-s", "--vpcd", f"127.0.0.1:{port}",
            "--applet-aid", vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
            "--cap-code", str(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"),
            "--rom-mask", str(ROOT / "build/choupi-pc/flash")]


memory = OUT / "one-pair-restart.bin"
memory.write_bytes(b"")
Path(f"{memory}.cap-registry").unlink(missing_ok=True)
log_path = LOGS / "rtk-07-one-pair-emulator.log"
process = None
connection = None
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    command = command_for(memory, listener.getsockname()[1])

    def start(phase: str):
        global process, connection
        with log_path.open("ab") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log,
                                       start_new_session=True)
        connection, _ = vpcd.accept_vpcd(listener, process, 60, log_path, phase)
        connection.settimeout(60)
        vpcd.send_message(connection, b"\x01")
        vpcd.send_message(connection, b"\x04")
        assert vpcd.receive_message(connection) == bytes.fromhex("3B800181")
        response = vpcd.exchange(connection, bytes.fromhex("00A4040000"), f"SELECT ISD {phase}")
        assert response[-2:] == b"\x90\x00", response.hex()
        scp = vpcd.Scp03(connection)
        scp.authenticate()
        print(f"RTK07:SESSION phase={phase} select=9000 authenticate=9000", flush=True)
        return scp

    def stop(phase: str):
        global process, connection
        connection.close()
        connection = None
        process.wait(timeout=30)
        print(f"RTK07:EXIT phase={phase} rc={process.returncode}", flush=True)
        assert process.returncode == 0

    try:
        scp = start("initial")
        response = vpcd.load_package(scp, (OUT / "pair01-A.bin").read_bytes(), A, ANY)
        a_sw = int.from_bytes(response[-2:], "big")
        print(f"RTK07:LOAD aid={A.hex().upper()} sw={a_sw:04X}", flush=True)
        assert a_sw == 0x9000, f"A control rejected {a_sw:04X}"
        package_status(scp, "after-A")
        response = vpcd.load_package(scp, (OUT / "pair01-B.bin").read_bytes(), B, ANY)
        b_sw = int.from_bytes(response[-2:], "big")
        print(f"RTK07:LOAD aid={B.hex().upper()} sw={b_sw:04X}", flush=True)
        data = package_status(scp, "after-B")
        if b_sw == 0x9000:
            vulnerability = True
            assert data.count(A) == data.count(B) == 1
            print("RTK07:BEHAVIOR cycle_admitted_vulnerable_shape", flush=True)
            for aid in (A, B):
                for related in (False, True):
                    sw = delete(scp, aid, related, "before-restart")
                    assert sw == 0x6985, f"vulnerable DELETE changed to {sw:04X}"
        elif b_sw in (0x6A80, 0x6985):
            vulnerability = False
            assert data.count(A) == 1 and data.count(B) == 0
            print("RTK07:BEHAVIOR cycle_rejected_fixed_control", flush=True)
            # Recoverability of the package left by the rejected cycle closer.
            assert delete(scp, A, False, "fixed-control-before-restart") == 0x9000
            assert delete(scp, A, True, "fixed-control-after-recovery") == 0x6A88
            assert delete(scp, B, False, "fixed-control-not-loaded") == 0x6A88
            assert delete(scp, B, True, "fixed-control-not-loaded") == 0x6A88
            package_status(scp, "after-recovery-delete")
        else:
            raise AssertionError(f"unexpected B status {b_sw:04X}")
        stop("initial")

        scp = start("restart")
        data = package_status(scp, "after-restart")
        if vulnerability:
            assert data.count(A) == data.count(B) == 1
            for aid in (A, B):
                for related in (False, True):
                    assert delete(scp, aid, related, "after-restart") == 0x6985
        else:
            assert data.count(A) == data.count(B) == 0
            assert delete(scp, A, False, "fixed-control-after-restart") == 0x6A88
            assert delete(scp, B, True, "fixed-control-after-restart") == 0x6A88
        # Valid independent LOAD/DELETE is the post-rewrite health control.
        response = vpcd.load_package(scp, (OUT / "ninth.bin").read_bytes(), NINTH, ANY)
        ninth_sw = int.from_bytes(response[-2:], "big")
        print(f"RTK07:CONTROL_LOAD aid={NINTH.hex().upper()} sw={ninth_sw:04X}", flush=True)
        assert ninth_sw == 0x9000
        assert delete(scp, NINTH, False, "independent-control") == 0x9000
        package_status(scp, "final")
        stop("restart")
        print(f"RTK07:SUMMARY one_pair=complete restart=complete vulnerable={str(vulnerability).lower()} "
              "four_pair_capacity=not_run failures=0", flush=True)
    finally:
        if connection is not None:
            connection.close()
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
