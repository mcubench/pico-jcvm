#!/usr/bin/env python3
from __future__ import annotations
import argparse
import os
import re
import shlex
import socket
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--emulator", type=Path)
parser.add_argument("--rom", type=Path)
parser.add_argument("--reader", help="exact PC/SC reader; omit host emulator options")
parser.add_argument("--label", required=True)
parser.add_argument("--descriptor", type=int, choices=(0, 1), default=1)
parser.add_argument("--fixture-dir", type=Path)
args = parser.parse_args()
if args.reader is None and (args.emulator is None or args.rom is None):
    parser.error("--emulator and --rom are required without --reader")
ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "build/review-20261207-bytecode"
H05 = args.fixture_dir or BASE / "h05"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd
import sio_cross_aid_vpcd_test as sio

CONTRACT = bytes.fromhex("A000000155000001")
SERVICE = bytes.fromhex("A000000155000002")
SERVICE_AID = bytes.fromhex("A00000015500000201")
CLIENT = bytes.fromhex("A000000155000003")
CLIENT_AID = bytes.fromhex("A00000015500000301")

def cap(path):
    os.environ["SIO_CROSS_AID_INCLUDE_DESCRIPTOR"] = str(args.descriptor)
    parsed = sio.cap_components(path)
    print(f"CAP path={path} sha256={sha256(path.read_bytes()).hexdigest()}", flush=True)
    return parsed

def exchange(conn, raw, label):
    conn.settimeout(20)
    response = vpcd.exchange(conn, raw, label)
    print(f"APDU label={label} command={raw.hex().upper()} response={response.hex().upper()}", flush=True)
    return response

def select(conn, aid, label):
    return exchange(conn, bytes((0, 0xA4, 4, 0, len(aid))) + aid, label)

def run_case(case, service_path):
    memory = BASE / f"h05-{args.label}-{case}.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    emu_log = ROOT / f"artifacts/logs/review-20261207-bytecode-h05-{args.label}-{case}-emulator.log"
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(args.emulator), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--package-id", "63", "--cap-code", str(dummy), "--rom-mask", str(args.rom)]
        with emu_log.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 30, emu_log, "H05")
            with connection:
                vpcd.send_message(connection, b"\x01")
                vpcd.send_message(connection, b"\x04")
                print(f"ATR={vpcd.receive_message(connection).hex().upper()}", flush=True)
                exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD setup")
                scp = vpcd.Scp03(connection)
                scp.authenticate()
                for item, label, aid in (
                    (cap(H05 / "cap/contract/contract/javacard/contract.cap"), "contract", None),
                    (cap(service_path), "service", SERVICE_AID),
                    (cap(H05 / "cap/client-exploit.cap"), "client", CLIENT_AID),
                ):
                    response = vpcd.load_package(scp, item[0], item[1])
                    print(f"GP LOAD case={case} package={label} response={response.hex().upper()}", flush=True)
                    if aid is not None:
                        response = vpcd.install_applet(scp, item[1], aid, aid)
                        print(f"GP INSTALL case={case} package={label} response={response.hex().upper()}", flush=True)
                select(connection, CLIENT_AID, f"SELECT client {case}")
                for ins in range(0x50, 0x59):
                    response = exchange(connection, bytes((0x80, ins, 0, 0, 0)), f"case={case} INS={ins:02X}")
                    expected = expected_by_descriptor[args.descriptor][case][ins]
                    if response.hex().upper() != expected:
                        raise RuntimeError(
                            f"H05 mismatch case={case} INS={ins:02X} "
                            f"expected={expected} actual={response.hex().upper()}")
                response = exchange(connection, bytes.fromhex("00A4040000"), f"SELECT ISD health {case}")
                print(f"HEALTH case={case} response={response.hex().upper()}", flush=True)
                if not response.hex().upper().endswith("9000"):
                    raise RuntimeError(f"H05 host health failure case={case} response={response.hex().upper()}")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            print(f"EMULATOR case={case} exit={process.returncode}", flush=True)

def run_checked(command):
    print(f"COMMAND {shlex.join(map(str, command))}", flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=120)
    print(result.stdout, end="", flush=True)
    if result.returncode != 0:
        raise RuntimeError(f"command failed status={result.returncode}: {shlex.join(command)}")
    return result.stdout


def run_physical_case(case, service_path):
    gp_jar = ROOT / ".local-toolchain/globalplatformpro/tool/target/gp.jar"
    gp = [str(ROOT / "tools/env"), "java", "-jar", str(gp_jar),
          "--reader", args.reader]
    packages = (
        (H05 / "cap/contract/contract/javacard/contract.cap", True),
        (service_path, False),
        (H05 / "cap/client-exploit.cap", False),
    )
    try:
        for path, library in packages:
            print(f"CAP path={path} sha256={sha256(path.read_bytes()).hexdigest()}", flush=True)
            if args.descriptor:
                run_checked([str(ROOT / "tools/load-cap-with-descriptor"), args.reader, str(path)])
            else:
                run_checked(gp + ["--load" if library else "--install", str(path)])
        probes = [f"SELECT_CLIENT=00A4040009{CLIENT_AID.hex().upper()}"]
        probes += [f"INS{ins:02X}=80{ins:02X}000000" for ins in range(0x50, 0x59)]
        probes += ["SELECT_ISD=00A4040000", "HEALTH=80CADF7E00", "GP_DATA=80CA9F7F00"]
        output = run_checked([str(ROOT / "tools/env"), "java", "-cp",
                              str(BASE / "apdu-timer"), "ApduTimer", args.reader] + probes)
        responses = {match.group(1): match.group(3) + match.group(2) for match in re.finditer(
            r"APDU:RESULT label=(\S+) round=0 sw=([0-9A-F]+) data=([0-9A-F]*) elapsed_ms=", output)}
        for ins in range(0x50, 0x59):
            expected = expected_by_descriptor[args.descriptor][case][ins]
            actual = responses.get(f"INS{ins:02X}")
            if actual != expected:
                raise RuntimeError(f"H05 mismatch case={case} INS={ins:02X} "
                                   f"expected={expected} actual={actual}")
        for label in ("SELECT_CLIENT", "SELECT_ISD", "HEALTH", "GP_DATA"):
            response = responses.get(label, "")
            if not response.endswith("9000"):
                raise RuntimeError(f"H05 health failure case={case} label={label} response={response}")
    finally:
        cleanup_failures = []
        for aid in (CLIENT_AID, CLIENT, SERVICE_AID, SERVICE, CONTRACT):
            try:
                run_checked(gp + ["--delete", aid.hex().upper()])
            except Exception as error:
                cleanup_failures.append(f"{aid.hex().upper()}: {error}")
                print(f"H05:CLEANUP_FAIL aid={aid.hex().upper()} error={error}", flush=True)
        if cleanup_failures:
            if sys.exc_info()[0] is not None:
                print(f"H05:CLEANUP_ERRORS preserved_primary_error=1 errors={cleanup_failures}", flush=True)
            else:
                raise RuntimeError(f"H05 cleanup failures: {cleanup_failures}")


normal = {
    0x50: "0300009000", 0x51: "0300009000",
    0x52: "0300009000", 0x53: "0300009000", 0x54: "0300009000",
    0x55: "0012349000", 0x56: "0300009000", 0x57: "0300009000",
    0x58: "0012389000",
}
ref_short = dict(normal)
short_private = {ins: "0300009000" for ins in range(0x50, 0x59)}
short_global = {
    0x50: "0300009000", 0x51: "0300009000",
    0x52: "00005C9000", 0x53: "00015C9000", 0x54: "00005C9000",
    0x55: "0300009000", 0x56: "0012359000", 0x57: "0012369000",
    0x58: "0300009000",
}
valid_global = dict(short_global)
valid_global[0x55] = "0012349000"
valid_global[0x58] = "0012389000"
present = {
    "normal-control": normal,
    "valid-global-control": valid_global,
    "short-declared-private-ref-actual": short_private,
    "short-declared-global-ref-actual": short_global,
    "ref-declared-short-actual": ref_short,
}
# Without a Descriptor the declared kind is unavailable: actual-kind
# marshalling forwards discarded results, while typed consumers still reject.
absent = {case: dict(values) for case, values in present.items()}
absent["ref-declared-short-actual"][0x56] = "0012359000"
absent["short-declared-global-ref-actual"][0x50] = "00005C9000"
absent["short-declared-global-ref-actual"][0x51] = "00015C9000"
absent["short-declared-global-ref-actual"][0x58] = "0012389000"
expected_by_descriptor = {0: absent, 1: present}

cases = (
    ("normal-control", H05 / "cap/service/service/javacard/service.cap"),
    ("valid-global-control", H05 / "cap/service-global.cap"),
    ("short-declared-private-ref-actual", H05 / "cap/service-short-ref.cap"),
    ("short-declared-global-ref-actual", H05 / "cap/service-short-global.cap"),
    ("ref-declared-short-actual", H05 / "cap/service-ref-short.cap"),
)
if args.reader:
    if os.environ.get("PICO_JCVM_HOST_USB_ACCESS") != "1" and \
            os.environ.get("PICO2_HOST_USB_ACCESS") != "1":
        parser.error("physical mode requires PICO_JCVM_HOST_USB_ACCESS=1")
    run_checked([str(ROOT / "tools/env"), "javac", "-d", str(BASE / "apdu-timer"),
                 str(ROOT / "tests/hardware/ApduTimer.java")])
    print(f"PHYSICAL label={args.label} descriptor={args.descriptor} reader={args.reader} "
          "command_timeout_s=120", flush=True)
    runner = run_physical_case
else:
    print(f"HOST label={args.label} descriptor={args.descriptor} emulator={args.emulator} "
          f"emulator_sha256={sha256(args.emulator.read_bytes()).hexdigest()} "
          f"rom_sha256={sha256(args.rom.read_bytes()).hexdigest()} apdu_timeout_s=20", flush=True)
    runner = run_case
for case, service_path in cases:
    runner(case, service_path)
print(f"H05:PASS label={args.label} descriptor={args.descriptor} cases=5 "
      f"response_checks=45 transport={'pcsc' if args.reader else 'vpcd'}", flush=True)
