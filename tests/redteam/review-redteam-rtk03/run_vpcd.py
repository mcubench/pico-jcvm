#!/usr/bin/env python3
from __future__ import annotations

import os
import socket
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "build/review-redteam-rtk03"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import sio_cross_aid_vpcd_test as sio  # noqa: E402

LIB_AID = bytes.fromhex("A000000153000001")
ATTACK_PACKAGE = bytes.fromhex("A000000153000002")
ATTACK_AID = bytes.fromhex("A00000015300000201")
CONTROL_PACKAGE = bytes.fromhex("A000000153000003")
CONTROL_AID = bytes.fromhex("A00000015300000301")
EMULATOR_LOG = ROOT / "artifacts/logs/review-rtk03-emulator.log"


def exchange(connection: socket.socket, command: bytes, label: str) -> bytes:
    response = vpcd.exchange(connection, command, label)
    print(f"APDU {label} command={command.hex().upper()} response={response.hex().upper()}", flush=True)
    return response


def select(connection: socket.socket, aid: bytes, label: str) -> bytes:
    return exchange(connection, bytes((0x00, 0xA4, 0x04, 0x00, len(aid))) + aid, label)


def cap(path: Path):
    os.environ["SIO_CROSS_AID_INCLUDE_DESCRIPTOR"] = "1"
    parsed = sio.cap_components(path)
    print(f"CAP loaded path={path} sha256={sha256(path.read_bytes()).hexdigest()} descriptor=included", flush=True)
    return parsed


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    library = cap(BASE / "cap/lib/rtklib/javacard/rtklib.cap")
    attack = cap(BASE / "cap/attack/rtkattack/javacard/rtkattack.cap")
    control = cap(BASE / "cap/control/rtkcontrol/javacard/rtkcontrol.cap")
    assert library[1] == LIB_AID and not library[2]
    assert attack[1:] == (ATTACK_PACKAGE, [ATTACK_AID])
    assert control[1:] == (CONTROL_PACKAGE, [CONTROL_AID])

    memory = BASE / "vpcd.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    emulator = ROOT / "build/choupi-pc/choupi"
    rom_mask = ROOT / "build/choupi-pc/flash"
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    print(f"HOST emulator_sha256={sha256(emulator.read_bytes()).hexdigest()} rommask_sha256={sha256(rom_mask.read_bytes()).hexdigest()}", flush=True)
    print(f"SOURCE actual_head={subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()} requested_head=45474429", flush=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--package-id", "63", "--cap-code", str(dummy), "--rom-mask", str(rom_mask)]
        with EMULATOR_LOG.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, EMULATOR_LOG, "RTK-03")
            connection.settimeout(30)
            with connection:
                vpcd.send_message(connection, b"\x01")
                vpcd.send_message(connection, b"\x04")
                atr = vpcd.receive_message(connection)
                print(f"VPCD ATR={atr.hex().upper()}", flush=True)
                assert atr == bytes.fromhex("3B800181")
                assert exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")[-2:] == bytes.fromhex("9000")
                scp = vpcd.Scp03(connection)
                scp.authenticate()
                for item, label in ((library, "library"), (control, "control"), (attack, "attack")):
                    response = vpcd.load_package(scp, item[0], item[1])
                    print(f"GP LOAD {label} final_response={response.hex().upper()}", flush=True)
                    if item[2]:
                        response = vpcd.install_applet(scp, item[1], item[2][0], item[2][0])
                        print(f"GP INSTALL {label} response={response.hex().upper()}", flush=True)

                assert select(connection, CONTROL_AID, "SELECT same-type control")[-2:] == bytes.fromhex("9000")
                positive = exchange(connection, bytes.fromhex("8030000000"), "same-type T[] store/read")
                control_ok = positive == bytes.fromhex("C1039000")
                if control_ok:
                    print("TEST:PASS cross-package same-type control returned C1039000", flush=True)
                else:
                    print(f"TEST:FAIL same-type control/stage marker {positive.hex().upper()}", flush=True)

                assert select(connection, ATTACK_AID, "SELECT unrelated-type caller")[-2:] == bytes.fromhex("9000")
                exploit = exchange(connection, bytes.fromhex("8030000000"), "unrelated U[] cast/store/read")
                attack_recognized = True
                if exploit == bytes.fromhex("C3039000"):
                    print("RTK03:REPRODUCED T[] allocated with library CP[8] was accepted as caller U[] with the same CP[8]", flush=True)
                elif exploit[:1] in (b"\x4c", b"\xa5") and exploit[-2:] == bytes.fromhex("9000"):
                    print("RTK03:NOT_REPRODUCED unrelated array type was rejected", flush=True)
                else:
                    attack_recognized = False
                    print(f"TEST:FAIL attack/setup/stage response {exploit.hex().upper()}", flush=True)
                print(f"TEST:SUMMARY control_ok={int(control_ok)} attack_recognized={int(attack_recognized)}", flush=True)
                return 0 if control_ok and attack_recognized else 1
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"TEST:FAIL {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
