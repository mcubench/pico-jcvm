#!/usr/bin/env python3
from __future__ import annotations

import os
import socket
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "build/review-20261207-rtk01"
OLD_EMULATOR = Path(os.environ.get("RTK01_EMULATOR", str(ROOT / "build/review-redteam-global01/pc-max/choupi")))
OLD_ROM_MASK = Path(os.environ.get("RTK01_ROM_MASK", str(ROOT / "build/review-redteam-global01/pc-max/flash")))
EMULATOR_LOG = Path(os.environ.get("RTK01_EMULATOR_LOG", str(ROOT / "artifacts/logs/review-20261207-rtk01-emulator.log")))
MEMORY_PATH = Path(os.environ.get("RTK01_MEMORY", str(BASE / "vpcd.bin")))
RUNTIME_SOURCE = os.environ.get("RTK01_RUNTIME_SOURCE", "267569a4_per_prior_report")
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import sio_cross_aid_vpcd_test as sio  # noqa: E402

CLIENT_PACKAGE = bytes.fromhex("A000000151000004")
CLIENT_AID = bytes.fromhex("A00000015100000401")
SERVICE_PACKAGE = bytes.fromhex("A000000151000003")
SERVICE_AID = bytes.fromhex("A00000015100000301")
LIB_PACKAGE = bytes.fromhex("A000000151000002")


def exchange(connection: socket.socket, command: bytes, label: str) -> bytes:
    response = vpcd.exchange(connection, command, label)
    print(f"APDU label={label} command={command.hex().upper()} response={response.hex().upper()}", flush=True)
    return response


def select(connection: socket.socket, aid: bytes, label: str) -> bytes:
    command = bytes((0x00, 0xA4, 0x04, 0x00, len(aid))) + aid
    return exchange(connection, command, label)


def cap(path: Path):
    os.environ.pop("SIO_CROSS_AID_INCLUDE_DESCRIPTOR", None)
    parsed = sio.cap_components(path)
    print(f"CAP path={path} sha256={sha256(path.read_bytes()).hexdigest()} descriptor=omitted", flush=True)
    return parsed


def source_provenance() -> None:
    head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    status = subprocess.check_output(["git", "-C", str(ROOT), "status", "--short"], text=True).strip()
    diff_hash = sha256(subprocess.check_output(["git", "-C", str(ROOT), "diff", "--", "choupi/src", "tests/unit"])).hexdigest()
    print(f"SOURCE actual_head={head} host_runtime_historic_source={RUNTIME_SOURCE}", flush=True)
    print(f"SOURCE worktree_status_begin\n{status}\nSOURCE worktree_status_end", flush=True)
    print(f"SOURCE product_and_unit_diff_sha256={diff_hash}", flush=True)
    print(f"HOST emulator={OLD_EMULATOR} sha256={sha256(OLD_EMULATOR.read_bytes()).hexdigest()}", flush=True)
    print(f"HOST rom_mask={OLD_ROM_MASK} sha256={sha256(OLD_ROM_MASK.read_bytes()).hexdigest()}", flush=True)


def data(response: bytes) -> bytes:
    if len(response) != 22 or response[-2:] != bytes.fromhex("9000"):
        raise RuntimeError(f"invalid 20-byte oracle response: {response.hex().upper()}")
    return response[:-2]


def main() -> int:
    source_provenance()
    vpcd.ensure_algtest_load_code(ROOT)
    library = cap(BASE / "caps/contract-cap/sio/contract/javacard/contract.cap")
    service = cap(BASE / "caps/service-cap/sio/service/javacard/service.cap")
    client = cap(BASE / "caps/client-cap/sio/client/javacard/client.cap")
    if library[1:] != (LIB_PACKAGE, []) or service[1:] != (SERVICE_PACKAGE, [SERVICE_AID]) or client[1:] != (CLIENT_PACKAGE, [CLIENT_AID]):
        raise RuntimeError("fixture AID validation failed")

    memory = MEMORY_PATH
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    print(f"HOST dummy_load_code={dummy} sha256={sha256(dummy.read_bytes()).hexdigest()}", flush=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(OLD_EMULATOR), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--package-id", "63", "--cap-code", str(dummy), "--rom-mask", str(OLD_ROM_MASK)]
        print(f"HOST command={' '.join(command)} connect_timeout_s=90 apdu_timeout_s=30 shutdown_timeout_s=30", flush=True)
        with EMULATOR_LOG.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, EMULATOR_LOG, "RTK-01 follow-up")
            connection.settimeout(30)
            with connection:
                vpcd.send_message(connection, b"\x01")
                vpcd.send_message(connection, b"\x04")
                atr = vpcd.receive_message(connection)
                print(f"VPCD ATR={atr.hex().upper()}", flush=True)
                if atr != bytes.fromhex("3B800181"):
                    raise RuntimeError("unexpected ATR")
                if exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")[-2:] != bytes.fromhex("9000"):
                    raise RuntimeError("ISD SELECT failed")
                scp = vpcd.Scp03(connection)
                scp.authenticate()
                for item, label in ((library, "library"), (service, "service"), (client, "client")):
                    response = vpcd.load_package(scp, item[0], item[1])
                    print(f"GP LOAD label={label} final_response={response.hex().upper()}", flush=True)
                    if item[2]:
                        response = vpcd.install_applet(scp, item[1], item[2][0], item[2][0])
                        print(f"GP INSTALL label={label} response={response.hex().upper()}", flush=True)
                if select(connection, CLIENT_AID, "SELECT client")[-2:] != bytes.fromhex("9000"):
                    raise RuntimeError("client SELECT failed")
                denial = exchange(connection, bytes.fromhex("801A000000"), "direct-private-array negative control")
                read = data(exchange(connection, bytes.fromhex("8078000000"), "staged global Object[] read"))
                print("ORACLE read entered=%02X get=%02X cast=%02X length_access=%02X data=%02X read=%02X length=%02X client_pre=%02X client_post_data=%02X client_post_length=%02X client_post=%02X" %
                      (read[0], read[1], read[2], read[3], read[4], read[5], read[6], read[16], read[17], read[18], read[19]), flush=True)
                disclosure = (read[0] == 0xA5 and read[16] == 0xA0 and read[1:4] == b"\xA0\xA0\xA0" and read[5] == 0xA0 and read[4] == 0x5C and read[17] == 0x5C)
                print(f"RTK01:DISCLOSURE confirmed={int(disclosure)}", flush=True)
                write = data(exchange(connection, bytes.fromhex("8079000000"), "distinct-victim identity/read/write"))
                print("ORACLE write entered=%02X get=%02X cast=%02X length_access=%02X data_before=%02X read=%02X length=%02X victim_baseline=%u identity_matches=%u identity_index=%02X write=%02X changed_victims=%u first_changed=%02X identified_victim_after=%02X surviving_baseline=%u client_pre=%02X client_post_data=%02X client_post_length=%02X client_post=%02X" %
                      (write[0], write[1], write[2], write[3], write[4], write[5], write[6], write[7], write[8], write[9], write[10], write[11], write[12], write[13], write[14], write[16], write[17], write[18], write[19]), flush=True)
                private_write = (write[0] == 0xA5 and write[16] == 0xA0 and write[7] == 48 and write[4] == 0x5C and write[10] == 0xA0 and write[17] == 0x66 and write[19] == 0xA0)
                client_object_intact = (write[16] == 0xA0 and write[17] == 0x5C and write[18] == 1 and write[19] == 0xA0)
                distinct_victim_write = (write[0] == 0xA5 and write[7] == 48 and write[8] == 1 and
                                         write[9] < 48 and write[4] == (0x20 + write[9]) and
                                         write[10] == 0xA0 and write[11] == 1 and write[9] == write[12] and
                                         write[13] == 0x66 and write[14] == 47 and client_object_intact)
                print(f"RTK01:PRIVATE_WRITE confirmed={int(private_write)}", flush=True)
                print(f"RTK01:DISTINCT_VICTIM_WRITE confirmed={int(distinct_victim_write)}", flush=True)
                following = exchange(connection, bytes.fromhex("8010000000"), "next valid SIO control")
                setup_denial = read[16] == 0x01 and write[16] == 0x01
                secure_service_read = read[16] == 0xA0 and 0x01 in (read[1], read[2], read[3], read[5])
                secure_service_write = write[16] == 0xA0 and 0x01 in (write[1], write[2], write[3], write[5], write[10])
                print(f"RTK01:CLIENT_SETUP_DENIAL confirmed={int(setup_denial)} read_setup={read[16]:02X} write_setup={write[16]:02X}", flush=True)
                print(f"RTK01:SERVICE_SECURE_REJECTION read={int(secure_service_read)} write={int(secure_service_write)}", flush=True)
                complete = following == bytes.fromhex("45679000") and denial == bytes.fromhex("5A319000") and read[0] == 0xA5 and write[0] == 0xA5
                print(f"ORACLE direct_negative_control={denial.hex().upper()} next_valid={following.hex().upper()} execution_complete={int(complete)}", flush=True)
                print(f"RTK01:ORACLE_COMPLETE status={int(complete)}", flush=True)
                return 0 if complete else 1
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
