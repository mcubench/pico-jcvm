#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "build/review-20261207b-rtk01"
A1 = ROOT / "build/review-20261207-rtk01"
VULNERABLE_EMULATOR = ROOT / "build/review-redteam-global01/pc-max/choupi"
VULNERABLE_ROM = ROOT / "build/review-redteam-global01/pc-max/flash"
FIXED_EMULATOR = A1 / "postfix-78373966/pc/choupi"
FIXED_ROM = A1 / "postfix-78373966/pc/flash"
DUMMY = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import sio_cross_aid_vpcd_test as sio  # noqa: E402

CLIENT_PACKAGE = bytes.fromhex("A000000151000004")
CLIENT_AID = bytes.fromhex("A00000015100000401")
SERVICE_PACKAGE = bytes.fromhex("A000000151000003")
SERVICE_AID = bytes.fromhex("A00000015100000301")
LIB_PACKAGE = bytes.fromhex("A000000151000002")
BASELINE_STATE = bytes.fromhex("002F00009000")
COMPROMISED_STATE = bytes.fromhex("012F01019000")
ATTACK_SUCCESS = bytes.fromhex("A5A0A0A000A001300100A00100012FA0A05C01A09000")
_original_exchange = vpcd.exchange


def traced_exchange(connection: socket.socket, command: bytes, label: str) -> bytes:
    response = _original_exchange(connection, command, label)
    print(f"APDU label={label} command={command.hex().upper()} response={response.hex().upper()}", flush=True)
    return response


vpcd.exchange = traced_exchange


def exchange(connection: socket.socket, command: bytes, label: str) -> bytes:
    return vpcd.exchange(connection, command, label)


def select(connection: socket.socket, aid: bytes, label: str) -> bytes:
    command = bytes((0x00, 0xA4, 0x04, 0x00, len(aid))) + aid + b"\x00"
    return exchange(connection, command, label)


def stage(name: str) -> None:
    print(f"STAGE {name}", flush=True)


def check(label: str, actual: bytes, expected: bytes) -> None:
    print(f"ORACLE label={label} actual={actual.hex().upper()} expected={expected.hex().upper()} pass={int(actual == expected)}", flush=True)
    if actual != expected:
        raise RuntimeError(f"{label}: expected {expected.hex().upper()}, got {actual.hex().upper()}")


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def cap(path: Path):
    os.environ.pop("SIO_CROSS_AID_INCLUDE_DESCRIPTOR", None)
    parsed = sio.cap_components(path)
    print(f"CAP path={path} sha256={digest(path)} descriptor=omitted", flush=True)
    return parsed


def authenticate(connection: socket.socket) -> vpcd.Scp03:
    check("SELECT ISD", select(connection, bytes.fromhex("A000000151000000"), "SELECT ISD")[-2:], bytes.fromhex("9000"))
    scp = vpcd.Scp03(connection)
    scp.authenticate()
    return scp


def install_cap(scp: vpcd.Scp03, item, label: str) -> None:
    response = vpcd.load_package(scp, item[0], item[1])
    print(f"GP LOAD label={label} final_response={response.hex().upper()}", flush=True)
    if item[2]:
        response = vpcd.install_applet(scp, item[1], item[2][0], item[2][0])
        print(f"GP INSTALL label={label} response={response.hex().upper()}", flush=True)


def restart(connection: socket.socket, process: subprocess.Popen,
            listener: socket.socket, command: list[str], log_path: Path,
            phase: str):
    stage(phase)
    connection.close()
    process.wait(timeout=30)
    if process.returncode != 0:
        raise RuntimeError(f"emulator exit {process.returncode} before {phase}")
    with log_path.open("ab") as log:
        process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
    connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path, phase)
    connection.settimeout(30)
    vpcd.send_message(connection, b"\x01")
    vpcd.send_message(connection, b"\x04")
    atr = vpcd.receive_message(connection)
    print(f"VPCD phase={phase} ATR={atr.hex().upper()}", flush=True)
    if atr != bytes.fromhex("3B800181"):
        raise RuntimeError(f"unexpected ATR at {phase}")
    return process, connection


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("vulnerable", "fixed"), required=True)
    args = parser.parse_args()
    vulnerable = args.mode == "vulnerable"
    emulator = VULNERABLE_EMULATOR if vulnerable else FIXED_EMULATOR
    rom = VULNERABLE_ROM if vulnerable else FIXED_ROM
    runtime_source = "267569a4_per_prior_report" if vulnerable else "78373966_exact_A1_fixed_archive"
    prefix = ROOT / f"artifacts/logs/review-20261207b-rtk01-{args.mode}"
    log_path = Path(f"{prefix}-emulator.log")
    memory = BASE / f"{args.mode}-vpcd.bin"

    print(f"MODE {args.mode} scope=host_VPCD_only", flush=True)
    print(f"SOURCE actual_head={subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()} host_runtime_source={runtime_source}", flush=True)
    print(f"SOURCE product_and_unit_diff_sha256={sha256(subprocess.check_output(['git', '-C', str(ROOT), 'diff', '--', 'choupi/src', 'tests/unit'])).hexdigest()}", flush=True)
    for label, path in (("emulator", emulator), ("rom_mask", rom), ("dummy_load_code", DUMMY), ("harness", Path(__file__))):
        print(f"HOST {label}={path} sha256={digest(path)}", flush=True)
    for path in sorted((Path(__file__).resolve().parent / "fixture").rglob("*.java")):
        print(f"FIXTURE source={path} sha256={digest(path)}", flush=True)
    for label, path in (("A1_vulnerable_raw_log", ROOT / "artifacts/logs/review-20261207-rtk01-vpcd.log"), ("A1_fixed_raw_log", ROOT / "artifacts/logs/review-20261207-rtk01-postfix-78373966-vpcd.log")):
        print(f"COMPARISON {label}={path} sha256={digest(path)}", flush=True)

    vpcd.ensure_algtest_load_code(ROOT)
    library = cap(BASE / "caps/contract-cap/sio/contract/javacard/contract.cap")
    service = cap(BASE / "caps/service-cap/sio/service/javacard/service.cap")
    client = cap(BASE / "caps/client-cap/sio/client/javacard/client.cap")
    if library[1:] != (LIB_PACKAGE, []) or service[1:] != (SERVICE_PACKAGE, [SERVICE_AID]) or client[1:] != (CLIENT_PACKAGE, [CLIENT_AID]):
        raise RuntimeError("fixture AID validation failed")
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--package-id", "63", "--cap-code", str(DUMMY), "--rom-mask", str(rom)]
        print(f"HOST command={' '.join(command)} connect_timeout_s=90 apdu_timeout_s=30 shutdown_timeout_s=30", flush=True)
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
        connection = None
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path, "B2 initial")
            connection.settimeout(30)
            vpcd.send_message(connection, b"\x01")
            vpcd.send_message(connection, b"\x04")
            atr = vpcd.receive_message(connection)
            print(f"VPCD phase=initial ATR={atr.hex().upper()}", flush=True)
            if atr != bytes.fromhex("3B800181"):
                raise RuntimeError("unexpected initial ATR")
            stage("fresh empty persistent state; install library/service/client")
            scp = authenticate(connection)
            for item, label in ((library, "library"), (service, "service"), (client, "client")):
                install_cap(scp, item, label)
            check("SELECT client", select(connection, CLIENT_AID, "SELECT client")[-2:], bytes.fromhex("9000"))
            check("direct private-array negative control", exchange(connection, bytes.fromhex("801A000000"), "direct private-array negative control"), bytes.fromhex("5A319000"))
            check("valid SIO control", exchange(connection, bytes.fromhex("8010000000"), "valid SIO control"), bytes.fromhex("45679000"))
            stage("independent persistent security-state baseline")
            check("baseline authorization=00 controls=47 retained=null protected=denied", exchange(connection, bytes.fromhex("8074000000"), "prepare and read security state"), BASELINE_STATE)
            stage("A1 global-Object[] setup; target authorization array at independent victim index 0")
            attack = exchange(connection, bytes.fromhex("8079000000"), "distinct-victim authorization write")
            print(f"ORACLE attack entered={attack[0]:02X} get={attack[1]:02X} cast={attack[2]:02X} length_access={attack[3]:02X} before={attack[4]:02X} read={attack[5]:02X} length={attack[6]:02X} baselines={attack[7]} identity_matches={attack[8]} identity_index={attack[9]:02X} write={attack[10]:02X} changed={attack[11]} first_changed={attack[12]:02X} after={attack[13]:02X} surviving={attack[14]} retained_identity={attack[15]:02X} client_setup={attack[16]:02X} client_byte={attack[17]:02X} client_length={attack[18]} client_post={attack[19]:02X}", flush=True)
            if vulnerable:
                check("exact independent authorization victim mutation", attack, ATTACK_SUCCESS)
                check("API observes unauthorized authorization and unaffected controls", exchange(connection, bytes.fromhex("8070000000"), "post-attack security state"), COMPROMISED_STATE)
                print("RTK01B2:SENSITIVE_WRITE confirmed=1 victim=service_persistent_authorization_byte old=00 new=01 controls_unaffected=47 protected_operation=allowed", flush=True)
                stage("bounded GC request; failures are explicit blocked variants")
                gc_response = exchange(connection, bytes.fromhex("8072000000"), "GC plus security state")
                if gc_response == COMPROMISED_STATE:
                    print("ORACLE label=retained forged reference and authorization survive GC actual=" + gc_response.hex().upper() + " expected=" + COMPROMISED_STATE.hex().upper() + " pass=1", flush=True)
                    print("RTK01B2:GC_SURVIVAL confirmed=1", flush=True)
                elif gc_response == bytes.fromhex("6F00"):
                    print("RTK01B2:GC_SURVIVAL blocked=1 response=6F00 allocation_pressure=0", flush=True)
                    check("security state after blocked GC request", exchange(connection, bytes.fromhex("8070000000"), "post-GC-failure security state"), COMPROMISED_STATE)
                    check("next valid SIO after blocked GC request", exchange(connection, bytes.fromhex("8010000000"), "next valid SIO after GC failure"), bytes.fromhex("45679000"))
                else:
                    raise RuntimeError(f"unexpected GC oracle {gc_response.hex().upper()}")
                process, connection = restart(connection, process, listener, command, log_path, "VPCD restart after compromise")
                print(f"PERSIST memory_after_reconnect={memory} sha256={digest(memory)} cap_registry_sha256={digest(Path(str(memory) + '.cap-registry'))}", flush=True)
                check("SELECT client after restart", select(connection, CLIENT_AID, "SELECT client after restart")[-2:], bytes.fromhex("9000"))
                check("authorization and retained reference survive restart", exchange(connection, bytes.fromhex("8070000000"), "post-restart security state"), COMPROMISED_STATE)
                print("RTK01B2:DURABLE_RESTART confirmed=1 semantics=persistent_flash_model_not_transient_reset_RAM", flush=True)

                stage("delete and reinstall client package/AID in same registry while service retains victim")
                scp = authenticate(connection)
                check("DELETE client package related", vpcd.delete_object(scp, CLIENT_PACKAGE, True, "DELETE client package related")[-2:], bytes.fromhex("9000"))
                check("deleted client AID absent", select(connection, CLIENT_AID, "SELECT deleted client")[-2:], bytes.fromhex("6A82"))
                check("service survives dependent client deletion", select(connection, SERVICE_AID, "SELECT surviving service")[-2:], bytes.fromhex("9000"))
                scp = authenticate(connection)
                install_cap(scp, client, "client same-AID reinstall")
                check("SELECT reinstalled client", select(connection, CLIENT_AID, "SELECT reinstalled client")[-2:], bytes.fromhex("9000"))
                check("service reference survives client package/AID replacement", exchange(connection, bytes.fromhex("8070000000"), "post-client-reinstall security state"), COMPROMISED_STATE)
                print("RTK01B2:CLIENT_AID_SLOT_REUSE confirmed=1 service_victim_unchanged=1", flush=True)

                stage("delete and reinstall service package/AID; verify old authority is cleaned up")
                scp = authenticate(connection)
                check("DELETE service package related", vpcd.delete_object(scp, SERVICE_PACKAGE, True, "DELETE service package related")[-2:], bytes.fromhex("9000"))
                check("deleted service AID absent", select(connection, SERVICE_AID, "SELECT deleted service")[-2:], bytes.fromhex("6A82"))
                check("SELECT client while service absent", select(connection, CLIENT_AID, "SELECT client with deleted service")[-2:], bytes.fromhex("9000"))
                check("deleted service SIO returns no state data", exchange(connection, bytes.fromhex("8070000000"), "security state with deleted service"), bytes.fromhex("9000"))
                scp = authenticate(connection)
                install_cap(scp, service, "service same-AID reinstall")
                check("SELECT client with reinstalled service", select(connection, CLIENT_AID, "SELECT client with reinstalled service")[-2:], bytes.fromhex("9000"))
                check("service replacement starts unauthorized with null retained reference", exchange(connection, bytes.fromhex("8074000000"), "prepare replaced service security state"), BASELINE_STATE)
                print("RTK01B2:SERVICE_REPLACEMENT_CLEANUP confirmed=1 old_authorization_survived=0 old_retained_reference_survived=0", flush=True)
                reattack = exchange(connection, bytes.fromhex("8079000000"), "attack after service same-AID reinstall")
                if reattack == ATTACK_SUCCESS:
                    check("reused service API observes new compromise", exchange(connection, bytes.fromhex("8070000000"), "post-reinstall-attack security state"), COMPROMISED_STATE)
                    print("RTK01B2:SERVICE_REINSTALL_REATTACK confirmed=1", flush=True)
                elif len(reattack) == 22 and reattack[2] in (0x01, 0x03):
                    check("blocked reattack leaves replaced service unauthorized", exchange(connection, bytes.fromhex("8070000000"), "post-blocked-reattack security state"), BASELINE_STATE)
                    print(f"RTK01B2:SERVICE_REINSTALL_REATTACK blocked=1 cast_status={reattack[2]:02X} authorization_unchanged=1", flush=True)
                else:
                    raise RuntimeError(f"unexpected reattack response {reattack.hex().upper()}")
                check("next valid SIO control", exchange(connection, bytes.fromhex("8010000000"), "next valid SIO control"), bytes.fromhex("45679000"))
                print("RTK01B2:SERVICE_AID_SLOT_REUSE confirmed=1 subsequent_service_valid=1", flush=True)
            else:
                if attack[2] != 0x01:
                    raise RuntimeError("A1 fixed comparison did not reject at service cast")
                check("A1 fixed archive leaves security state at baseline", exchange(connection, bytes.fromhex("8070000000"), "fixed post-attempt security state"), BASELINE_STATE)
                process, connection = restart(connection, process, listener, command, log_path, "A1 fixed restart comparison")
                check("SELECT fixed client after restart", select(connection, CLIENT_AID, "SELECT fixed client after restart")[-2:], bytes.fromhex("9000"))
                check("A1 fixed denial remains after restart", exchange(connection, bytes.fromhex("8070000000"), "fixed post-restart security state"), BASELINE_STATE)
                print("RTK01B2:A1_FIXED_COMPARISON confirmed=1 service_cast_SecurityException=1 authorization_unchanged=1", flush=True)

            stage("cleanup generated packages and health")
            scp = authenticate(connection)
            for aid, label in ((CLIENT_PACKAGE, "cleanup DELETE client"), (SERVICE_PACKAGE, "cleanup DELETE service"), (LIB_PACKAGE, "cleanup DELETE library")):
                check(label, vpcd.delete_object(scp, aid, True, label)[-2:], bytes.fromhex("9000"))
            check("cleaned client AID absent", select(connection, CLIENT_AID, "SELECT cleaned client")[-2:], bytes.fromhex("6A82"))
            check("cleaned service AID absent", select(connection, SERVICE_AID, "SELECT cleaned service")[-2:], bytes.fromhex("6A82"))
            check("ISD healthy after cleanup", select(connection, bytes.fromhex("A000000151000000"), "SELECT ISD after cleanup")[-2:], bytes.fromhex("9000"))
            print(f"RTK01B2:ORACLE_COMPLETE mode={args.mode} status=1", flush=True)
            return 0
        finally:
            if connection is not None and connection.fileno() >= 0:
                connection.close()
            if process.poll() is None:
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
