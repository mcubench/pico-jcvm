#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import zlib

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "build/review-20261207b-capdiff"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd

MANIFEST = json.loads((BASE / "manifest.json").read_text())
EMULATOR = BASE / "pc/choupi"
ROM_MASK = BASE / "pc/flash"
DUMMY = BASE / "cases/semantic-free.bin"
ACTIVE_CASE = "startup"
ORIGINAL_EXCHANGE = vpcd.exchange


def logged_exchange(connection, command, label):
    print(f"APDU:TX case={ACTIVE_CASE} label={label} hex={command.hex().upper()}", flush=True)
    try:
        response = ORIGINAL_EXCHANGE(connection, command, label)
    except Exception as error:
        print(f"APDU:RX_ERROR case={ACTIVE_CASE} label={label} error={type(error).__name__}:{error}", flush=True)
        raise
    print(f"APDU:RX case={ACTIVE_CASE} label={label} hex={response.hex().upper()}", flush=True)
    return response


vpcd.exchange = logged_exchange


def registry_packages(path):
    if not path.exists():
        return None
    data = path.read_bytes()
    if len(data) < 14 or data[:4] != b"VCR1" or data[4] not in (1, 2):
        raise ValueError("invalid VCR header")
    if int.from_bytes(data[-4:], "big") != zlib.crc32(data[:-4]):
        raise ValueError("invalid VCR CRC")
    count = data[9]
    offset = 10
    packages = []
    for _ in range(count):
        package_id = data[offset]
        offset += 1
        length = data[offset]
        offset += 1
        aid = data[offset:offset + length]
        if len(aid) != length:
            raise ValueError("truncated VCR AID")
        offset += length
        code_length = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4 + code_length
        instance_count = data[offset]
        offset += 1
        for _ in range(instance_count):
            for _ in range(2):
                length = data[offset]
                offset += 1 + length
            offset += 2
            if data[4] == 2:
                offset += 1
        packages.append({"package_id": package_id, "aid": aid.hex().upper()})
    if offset != len(data) - 4:
        raise ValueError("VCR trailing data")
    return packages


def expected_semantic_responses():
    return [
        ("receiver_association", "8010000000", "005A9000"),
        ("cp_type_resolution", "8011000000", "7F0302019000"),
        ("access_kinds", "8012000000", "11112222333344449000"),
        ("static_initialization", "8013000000", "123456781122339000"),
        ("method_overload_selection", "8014000000", "010500059000"),
        ("method_body_and_virtual_selection", "8015000000", "0202339000"),
        ("exception_handling", "8016000000", "63469000"),
        ("interface_dispatch", "8017000000", "0009019000"),
        ("static_persistent_write", "801A004400", "449000"),
        ("static_after_write", "8013000000", "123456784422339000"),
        ("next_valid_applet", "8018000000", "A55A9000"),
    ]


def stop_process(process, connection, timeout=""):
    if connection is not None:
        connection.close()
    try:
        return process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            return process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait(timeout=4)


def run_entry(entry, semantic=False):
    global ACTIVE_CASE
    name = entry["name"]
    ACTIVE_CASE = name
    code_path = Path(entry["path"])
    code_digest = hashlib.sha256(code_path.read_bytes()).hexdigest()
    expected_sha = entry.get("sha256", code_digest)
    package_aid = bytes.fromhex(entry["package_aid"])
    applet_aid_hex = entry.get("applet_aid")
    expected_load = entry.get("expected_load", "accept")
    memory = BASE / "states" / f"{name}.bin"
    memory.parent.mkdir(parents=True, exist_ok=True)
    memory.write_bytes(b"")
    registry_path = Path(f"{memory}.cap-registry")
    registry_path.unlink(missing_ok=True)
    emulator_log = ROOT / f"artifacts/logs/review-20261207b-capdiff-vpcd-{name}-emulator.log"
    result = {
        "name": name, "sha256": code_digest, "expected_sha256": expected_sha,
        "expected_load": expected_load, "ok": False, "health": False,
        "load_sw": None, "publication": None, "responses": [], "errors": [],
        "registry": None, "emulator_rc": None,
    }
    process = None
    connection = None
    scp = None
    started = time.monotonic()
    print(f"CASE:START name={name} sha256={code_digest} bytes={code_path.stat().st_size} expected_load={expected_load} semantic={int(semantic)} bound_s=90", flush=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(EMULATOR), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid",
                   applet_aid_hex or vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
                   "--cap-code", str(DUMMY), "--rom-mask", str(ROM_MASK)]
        with emulator_log.open("wb") as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log,
                                       start_new_session=True)
        try:
            try:
                connection, _ = vpcd.accept_vpcd(listener, process, 15, emulator_log, name)
                connection.settimeout(12)
                vpcd.send_message(connection, b"\x01")
                vpcd.send_message(connection, b"\x04")
                atr = vpcd.receive_message(connection)
                print(f"CONTROL:ATR case={name} hex={atr.hex().upper()}", flush=True)
                if atr != bytes.fromhex("3B800181"):
                    raise RuntimeError(f"ATR mismatch {atr.hex().upper()}")
                select = logged_exchange(connection, bytes.fromhex("00A4040000"), "initial SELECT ISD")
                if select[-2:] != b"\x90\x00":
                    raise RuntimeError(f"initial ISD SW={select[-2:].hex().upper()}")
                scp = vpcd.Scp03(connection)
                scp.authenticate()
                response = vpcd.load_package(
                    scp, code_path.read_bytes(), package_aid,
                    (0x9000, 0x6310, 0x6A80, 0x6A82, 0x6A86, 0x6985, 0x6F00, 0x6700))
                result["load_sw"] = response[-2:].hex().upper()
                accepted = response[-2:] in (b"\x90\x00", b"\x63\x10")
                if accepted and semantic:
                    if applet_aid_hex is None:
                        raise RuntimeError("semantic entry has no applet AID")
                    applet_aid = bytes.fromhex(applet_aid_hex)
                    installed = vpcd.install_applet(scp, package_aid, applet_aid, applet_aid)
                    print(f"INSTALL:RESULT case={name} sw={installed[-2:].hex().upper()}", flush=True)
                    if installed[-2:] != b"\x90\x00":
                        raise RuntimeError("INSTALL did not return 9000")
                    select = bytes((0, 0xA4, 4, 0, len(applet_aid))) + applet_aid + b"\x00"
                    selected = logged_exchange(connection, select, "SELECT semantic applet")
                    if selected[-2:] != b"\x90\x00":
                        raise RuntimeError("semantic applet SELECT did not return 9000")
                    responses_ok = True
                    for label, apdu_hex, expected in expected_semantic_responses():
                        response = logged_exchange(connection, bytes.fromhex(apdu_hex), label)
                        response_hex = response.hex().upper()
                        result["responses"].append({"label": label, "apdu": apdu_hex,
                                                   "expected": expected, "response": response_hex})
                        responses_ok = responses_ok and response_hex == expected
                    if not responses_ok:
                        raise RuntimeError("one or more semantic responses differed from positive control")
                    print(f"CONTROL:TX case={name} operation=reader_reset hex=02", flush=True)
                    vpcd.send_message(connection, b"\x02")
                    vpcd.send_message(connection, b"\x04")
                    atr = vpcd.receive_message(connection)
                    print(f"CONTROL:ATR_AFTER_RESET case={name} hex={atr.hex().upper()}", flush=True)
                    if atr != bytes.fromhex("3B800181"):
                        raise RuntimeError("reset ATR mismatch")
                    selected = logged_exchange(connection, select, "SELECT semantic applet after reset")
                    result["select_after_reset"] = selected.hex().upper()
                    response = logged_exchange(connection, bytes.fromhex("8013000000"), "static_after_reader_reset")
                    result["responses"].append({"label": "static_after_reader_reset", "apdu": "8013000000",
                                               "expected": "123456784422339000", "response": response.hex().upper()})
                    if selected[-2:] != b"\x90\x00" or response.hex().upper() != "123456784422339000":
                        raise RuntimeError("static state or applet selection was not valid after reset")
                    logged_exchange(connection, bytes.fromhex("00A4040008A00000015100000000"), "SELECT ISD after reader reset")
                    scp = vpcd.Scp03(connection)
                    scp.authenticate()
            except Exception as error:
                result["errors"].append(f"operation:{type(error).__name__}:{error}")
                print(f"CASE:OPERATION_ERROR case={name} error={type(error).__name__}:{error}", flush=True)

            # Every case gets independent next-valid ISD and GP checks, even after rejected setup.
            try:
                if scp is None:
                    raise RuntimeError("secure channel not established")
                selected_isd = logged_exchange(connection, bytes.fromhex("00A4040008A00000015100000000"), "next valid SELECT ISD")
                if selected_isd[-2:] != b"\x90\x00":
                    raise RuntimeError("next-valid ISD SELECT failed")
                # Reselecting the ISD ends its secure channel, as on the
                # firmware (v0.4.1 review I-03): open a new session.
                scp = vpcd.Scp03(connection)
                scp.authenticate()
                packages = vpcd.get_status(scp, 0x20)
                result["get_status_response"] = packages.hex().upper()
                aid_record = bytes((0x4F, len(package_aid))) + package_aid
                result["publication"] = aid_record in packages
                get_data = scp.command(0xCA, 0x00, 0x66, b"", "next valid GP GET DATA", (0x9000,))
                result["select_isd"] = selected_isd.hex().upper()
                result["get_data"] = get_data.hex().upper()
                result["health"] = get_data[-2:] == b"\x90\x00"
                if get_data[-2:] != b"\x90\x00":
                    raise RuntimeError("next-valid ISD/GP status failure")
            except Exception as error:
                result["errors"].append(f"health:{type(error).__name__}:{error}")
                print(f"CASE:HEALTH_ERROR case={name} error={type(error).__name__}:{error}", flush=True)
        except Exception as error:
            result["errors"].append(f"startup:{type(error).__name__}:{error}")
            print(f"CASE:STARTUP_ERROR case={name} error={type(error).__name__}:{error}", flush=True)
        finally:
            if process is not None:
                result["emulator_rc"] = stop_process(process, connection)
                connection = None
    try:
        result["registry"] = registry_packages(registry_path)
        if result["registry"] is not None:
            result["registry_publication"] = any(bytes.fromhex(p["aid"]) == package_aid for p in result["registry"])
    except Exception as error:
        result["errors"].append(f"registry:{type(error).__name__}:{error}")
    expected_publication = expected_load == "accept"
    load_ok = (result["load_sw"] in ("9000", "6310")) if expected_publication else result["load_sw"] == "6A80"
    publication_ok = result["publication"] == expected_publication
    registry_ok = (result.get("registry_publication", result["publication"]) == expected_publication)
    result["ok"] = (code_digest == expected_sha and load_ok and publication_ok and registry_ok and
                    result["health"] and not result["errors"] and result["emulator_rc"] == 0)
    result["elapsed_s"] = round(time.monotonic() - started, 3)
    print(f"CASE:RESULT name={name} ok={int(result['ok'])} load_sw={result['load_sw']} "
          f"published={result['publication']} registry={result['registry']} health={int(result['health'])} "
          f"emulator_rc={result['emulator_rc']} errors={len(result['errors'])}", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("semantic", "matrix"), required=True)
    parser.add_argument("--case", action="append", default=[])
    args = parser.parse_args()
    entries = MANIFEST["controls"] if args.mode == "semantic" else MANIFEST["cases"]
    if args.case:
        entries = [entry for entry in entries if entry["name"] in args.case]
    results = [run_entry(entry, semantic=args.mode == "semantic" and entry["name"].startswith("semantic-"))
               for entry in entries]
    output = BASE / f"results-{args.mode}.json"
    output.write_text(json.dumps(results, indent=2) + "\n")
    passed = sum(result["ok"] for result in results)
    print(f"MODE:RESULTS path={output} sha256={hashlib.sha256(output.read_bytes()).hexdigest()}", flush=True)
    if args.mode == "semantic":
        pairs = {entry["name"]: entry for entry in results if entry["name"].startswith("semantic-")}
        if len(pairs) == 2:
            present = pairs["semantic-present"]["responses"]
            free = pairs["semantic-free"]["responses"]
            equal = present == free
            pair_passed = sum(pairs[name]["ok"] for name in pairs)
            print(f"DIFFERENTIAL:SUMMARY present_free_responses_equal={int(equal)} oracle_count={len(present)} pair_passed={pair_passed}/2 all_controls_passed={passed}/{len(results)}", flush=True)
            return 0 if pair_passed == 2 and passed == len(results) and equal else 1
    print(f"MATRIX:SUMMARY cases={len(results)} passed={passed} failed={len(results) - passed}", flush=True)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
