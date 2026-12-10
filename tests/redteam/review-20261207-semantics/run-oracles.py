#!/usr/bin/env python3
"""Run the same generated RTK-02/05 VPCD fixture on an isolated commit build."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/review-20261207-semantics"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

COMPONENTS = ("Header", "Directory", "Applet", "Import", "ConstantPool", "Class",
              "Method", "StaticField", "RefLocation", "Export")
CLIENT_APPLET = bytes.fromhex("A00000015100000401")
# Campaign B value. Since eb9b946e persistent arrays may hold foreign
# references, so current builds retain them; tools/test-b9-abort-nulling-vpcd
# passes the current value.
COMMIT_RTK02 = bytes.fromhex(os.environ.get(
    "RTK02_COMMIT_EXPECTED",
    "F033FF0300000F3F0101010101010101000001013F0101012400015A025A6B"))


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


def u16le(data: bytes, offset: int) -> int:
    return data[offset] | data[offset + 1] << 8


def decode_rtk02(data: bytes, aborted: bool, problems: list[str]) -> None:
    if len(data) != 31:
        problems.append(f"RTK-02 malformed {len(data)}-byte response")
        return
    label = "ABORT" if aborted else "COMMIT"
    setup = u16le(data, 0)
    foreign = u16le(data, 4)
    owner = u16le(data, 24)
    print(f"DECODE:RTK-02 {label} service_setup=0x{setup:04X} "
          f"client_setup=0x{data[2]:02X} echo_setup=0x{data[3]:02X} "
          f"foreign_inspect=0x{foreign:04X} locals=0x{data[6]:02X} "
          f"global_roots=0x{data[7]:02X} identity=0x{data[20]:02X}")
    print(f"DECODE:RTK-02 {label} details persistent_length=0x{data[26]:02X} "
          f"persistent_b0=0x{data[27]:02X} transient_length=0x{data[28]:02X} "
          f"transient_b0/b1=0x{data[29]:02X}/0x{data[30]:02X}")
    print(f"DECODE:RTK-02 {label} states local_p/t={data[8]}/{data[9]} "
          f"echo_p/t={data[10]}/{data[11]} global_p/t={data[12]}/{data[13]} "
          f"alias_p/t={data[14]}/{data[15]} foreign_raw={data[16]:02X}{data[17]:02X} "
          f"sio_global_p/t={data[18]}/{data[19]} retained_field_p/t={data[22]}/{data[23]} "
          f"foreign_access=0x{owner:04X}")
    if data[2] != 0xFF or data[3] != 3 or setup & 0x30 != 0x30:
        problems.append(f"RTK-02 {label} setup did not establish caller-global roots/SIO identity")
    if not aborted:
        if data != COMMIT_RTK02:
            problems.append(f"RTK-02 positive control mismatch got={data.hex().upper()} "
                            f"expected={COMMIT_RTK02.hex().upper()}")
        else:
            print("TEST:PASS RTK-02 commit/setup/positive-reuse control")
        return

    transient_denials = setup & 0xC0
    persistent_denials = setup & 0x300
    if transient_denials == 0xC0 and persistent_denials == 0x300 and foreign == 0:
        print("CONCLUSION:RTK-02 FOREIGN_TRANSIENT_AND_PERSISTENT_DENIED_BEFORE_RETENTION; "
              "post-abort SIO reads of all four foreign entries are null")
    elif foreign or setup & 0x0F:
        print("CONCLUSION:RTK-02 FOREIGN_ROOT_RETENTION_REACHED; inspect raw setup/inspect/states")
    else:
        problems.append("RTK-02 foreign routes indeterminate: neither complete denial nor retention")
    if data[7] & 0x3E == 0x3E and data[12] and data[13]:
        print(f"CONCLUSION:RTK-02 CALLER_GLOBAL_SURVIVOR both global arrays retain both entries; "
              f"persistent_state={data[12]} transient_state={data[13]} "
              "(1 exact type/length/payload, 2 live but changed type/length/payload)")
    elif data[7] & 0x36 == 0 and data[12] == 0 and data[13] == 0:
        print("CONCLUSION:RTK-02 CALLER_GLOBAL_NULL_EQUIVALENT both global containers remain "
              "but every aborted-object entry is null")
    else:
        print("CONCLUSION:RTK-02 CALLER_GLOBAL_PARTIAL_OR_INDETERMINATE_SURVIVAL")
    if data[6] & 0x0C == 0 and data[10] == 0 and data[11] == 0:
        print("CONCLUSION:RTK-02 SIO_ECHO_LOCAL_NULL_EQUIVALENT both unrooted echoed caller arrays null")
    else:
        print("CONCLUSION:RTK-02 SIO_ECHO_RETENTION_OR_STALE_REFERENCE; inspect raw states")
    if data[18] and data[19] and data[20] & 3 == 3:
        print("CONCLUSION:RTK-02 SIO_GLOBAL_RETURN_SURVIVES returned references are identical "
              "to caller-global entries after abort; this is not an independent foreign root")
    elif data[18] == 0 and data[19] == 0:
        print("CONCLUSION:RTK-02 SIO_GLOBAL_RETURN_NULL_EQUIVALENT")
    else:
        print("CONCLUSION:RTK-02 SIO_GLOBAL_RETURN_PARTIAL_OR_INDETERMINATE")
    if data[21] != 1:
        problems.append("RTK-02 host object deletion was not supported")
    if data[12] or data[13]:
        if data[20] & 0x3F != 0x3F:
            problems.append("RTK-02 cross-APDU survivor identity/field setup incomplete")
        else:
            print("CONCLUSION:RTK-02 SURVIVORS_ADMITTED_TO_POST_ABORT_FIELDS surviving objects "
                  "and independent aliases remain usable outside the aborted transaction")
    else:
        print("CONCLUSION:RTK-02 POST_ABORT_FIELDS_NULL_EQUIVALENT no survivor was admitted")
    if data[12] and data[13] and owner == 0x24:
        print("CONCLUSION:RTK-02 OWNER_ORACLE service traverses global containers but direct foreign "
              "array payload/length access is SecurityException-denied for both entries")
    elif not data[12] and not data[13] and owner == 0x48:
        print("CONCLUSION:RTK-02 OWNER_ORACLE_NOT_APPLICABLE no surviving foreign object to access")
    else:
        print(f"CONCLUSION:RTK-02 OWNER_ORACLE_UNEXPECTED foreign_access=0x{owner:04X}")


def decode_rtk02_gc(data: bytes, initial: bytes, aborted: bool,
                    problems: list[str]) -> None:
    label = "ABORT" if aborted else "COMMIT"
    if len(data) != 13:
        problems.append(f"RTK-02 GC {label} malformed {len(data)}-byte response")
        return
    print(f"DECODE:RTK-02 GC_{label} retained_pre_p/t={data[0]}/{data[1]} "
          f"alias_mask=0x{data[2]:02X} replacements={data[3]} flags=0x{data[4]:02X} "
          f"retained_post_p/t={data[5]}/{data[6]} identity_after=0x{data[7]:02X}")
    print(f"DECODE:RTK-02 GC_{label} details persistent_length=0x{data[8]:02X} "
          f"persistent_b0=0x{data[9]:02X} transient_length=0x{data[10]:02X} "
          f"transient_b0/b1=0x{data[11]:02X}/0x{data[12]:02X}")
    if not aborted:
        if data != bytes.fromhex("010103100301010F015A025A6B"):
            problems.append(f"RTK-02 commit GC positive control mismatch {data.hex().upper()}")
        else:
            print("TEST:PASS RTK-02 commit GC/replacement positive control")
        return
    if data[3] != 16 or data[4] & 2 == 0:
        problems.append("RTK-02 abort GC allocation setup failed")
        return
    if data[4] & 1 == 0:
        print("CONCLUSION:RTK-02 GC_REUSE_REFERENCE_COLLISION retained reference equals a "
              "replacement byte[3]; possible reuse/stale-reference evidence")
        return
    if data[0] == 0 and data[1] == 0:
        if initial[12] or initial[13]:
            print("CONCLUSION:RTK-02 GC_CLEARS_OR_NULLS_RETAINED_SURVIVORS no reusable live "
                  "reference remains for identity/UAF testing; initial globals were non-null")
        else:
            print("CONCLUSION:RTK-02 GC_ROUTE_NOT_APPLICABLE no aborted survivor existed")
        return
    if data[2] & 3 == 3 and data[7] == 0x0F and initial[26:31] == data[8:13]:
        print("CONCLUSION:RTK-02 GC_REUSE_NO_UAF_OBSERVED retained aliases, type/length/payload "
              "states, and distinctness from 16 byte[3] replacements unchanged after post-APDU GC")
    else:
        print("CONCLUSION:RTK-02 GC_IDENTITY_OR_PAYLOAD_CHANGE possible corruption/reuse evidence")


def decode_rtk05(data: bytes, aborted: bool, problems: list[str]) -> None:
    if len(data) != 6:
        problems.append(f"RTK-05 malformed {len(data)}-byte response")
        return
    label = "ABORT" if aborted else "COMMIT"
    print(f"DECODE:RTK-05 {label} setup=0x{data[0]:02X} roots=0x{data[1]:02X} "
          f"use_local/field/static/global={data[2]}/{data[3]}/{data[4]}/{data[5]}")
    if data[0] & 0x11 != 0x11:
        problems.append(f"RTK-05 {label} fresh non-JCRE AIOOBE was not caught non-null; "
                        f"setup=0x{data[0]:02X}")
        return
    print("TEST:PASS RTK-05 fresh non-JCRE AIOOBE caught across SIO")
    if data[0] & 0x0E != 0x0E:
        problems.append(f"RTK-05 {label} field/static/global retention setup incomplete")
        return
    if not aborted:
        if data == bytes.fromhex("1F0F01010101"):
            print("TEST:PASS RTK-05 commit control copied exception usable in every tested root")
        else:
            problems.append(f"RTK-05 commit positive control mismatch {data.hex().upper()}")
        return
    print("CONCLUSION:RTK-05 LOCAL_" +
          ("SURVIVES_USABLE" if data[1] & 1 and data[2] == 1 else "NULL_EQUIVALENT"
           if not data[1] & 1 and data[2] == 0 else "INDETERMINATE"))
    print("CONCLUSION:RTK-05 FIELDS_" +
          ("ROLLED_BACK_NULL" if data[1] & 6 == 0 and data[3] == 0 and data[4] == 0
           else "SURVIVE_OR_INDETERMINATE"))
    print("CONCLUSION:RTK-05 CALLER_GLOBAL_" +
          ("SURVIVES_USABLE residual abort escape" if data[1] & 8 and data[5] == 1
           else "NULL_EQUIVALENT" if not data[1] & 8 and data[5] == 0 else "INDETERMINATE"))


def main() -> int:
    if len(sys.argv) != 3:
        raise RuntimeError("usage: run-oracles.py COMMIT BUILD_NAME")
    commit, name = sys.argv[1:]
    fixture = OUT / "fixture"
    cap_paths = (fixture / "contract-cap/sio/contract/javacard/contract.cap",
                 fixture / "service-cap/sio/service/javacard/service.cap",
                 fixture / "client-cap/sio/client/javacard/client.cap")
    caps = [cap_components(path) for path in cap_paths]
    if caps[0][2] or len(caps[1][2]) != 1 or len(caps[2][2]) != 1:
        raise RuntimeError("generated fixture package shape mismatch")
    build = OUT / f"pc-{name}"
    emulator = build / "choupi"
    rom_mask = build / "flash"
    dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
    for required in (emulator, rom_mask, dummy, *cap_paths):
        if not required.is_file():
            raise RuntimeError(f"required artifact missing: {required}")
    print(f"RUN:SOURCE commit={commit} mode=host-vpcd profile=max_crypto")
    print(f"RUN:EMULATOR path={emulator} sha256={sha256(emulator)}")
    print(f"RUN:ROM_MASK path={rom_mask} sha256={sha256(rom_mask)}")
    print(f"RUN:DUMMY_CAP path={dummy} sha256={sha256(dummy)}")
    for label, path in zip(("contract", "service", "client"), cap_paths):
        print(f"RUN:CAP package={label} path={path} sha256={sha256(path)}")

    memory = OUT / f"vpcd-{name}.bin"
    memory.write_bytes(b"")
    Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    log_path = ROOT / f"artifacts/logs/review-20261207-semantics-vpcd-{name}.log"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / "tools/env"), str(emulator), "-m", str(memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--package-id", "63", "--cap-code", str(dummy),
                   "--rom-mask", str(rom_mask)]
        print(f"RUN:COMMAND {shlex.join(command)}")
        environment = os.environ.copy()
        environment["PICO_JCVM_TEST_OBJECT_DELETION"] = "1"
        environment["PICO_JCVM_HEAP_TRACE"] = "1"
        print("RUN:ENV PICO_JCVM_TEST_OBJECT_DELETION=1 PICO_JCVM_HEAP_TRACE=1 "
              "purpose=host-only GC evidence")
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=OUT, stdout=log, stderr=log,
                                       env=environment)
        connection = None
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 90, log_path,
                                             "review 20261207 semantics")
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
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            for cap, label in zip(caps, ("contract", "service", "client")):
                code, package_aid, applets = cap
                vpcd.load_package(scp, code, package_aid)
                if applets:
                    vpcd.install_applet(scp, package_aid, applets[0], applets[0])
                print(f"TEST:PASS installed generated {label} package")
            select_client = bytes((0x00, 0xA4, 0x04, 0x00, len(CLIENT_APPLET))) + CLIENT_APPLET
            selected = exchange(connection, select_client, "SELECT oracle client")
            if selected[-2:] != bytes.fromhex("9000"):
                raise RuntimeError(f"client SELECT failed: {selected.hex().upper()}")

            cases = (("RTK02_COMMIT", "8020010000", 31),
                     ("RTK02_COMMIT_GC", "8022000000", 13),
                     ("RTK02_ABORT", "8020000000", 31),
                     ("RTK02_ABORT_GC", "8022000000", 13),
                     ("RTK05_COMMIT", "8030010000", 6),
                     ("RTK05_ABORT", "8030000000", 6))
            responses = {}
            problems: list[str] = []
            for label, apdu, length in cases:
                response = exchange(connection, bytes.fromhex(apdu), label)
                if len(response) != length + 2 or response[-2:] != bytes.fromhex("9000"):
                    raise RuntimeError(f"{label} malformed/failed response {response.hex().upper()}")
                responses[label] = response[:-2]
            decode_rtk02(responses["RTK02_COMMIT"], False, problems)
            decode_rtk02_gc(responses["RTK02_COMMIT_GC"], responses["RTK02_COMMIT"],
                            False, problems)
            decode_rtk02(responses["RTK02_ABORT"], True, problems)
            decode_rtk02_gc(responses["RTK02_ABORT_GC"], responses["RTK02_ABORT"],
                            True, problems)
            decode_rtk05(responses["RTK05_COMMIT"], False, problems)
            decode_rtk05(responses["RTK05_ABORT"], True, problems)
            for problem in problems:
                print(f"SETUP:FAIL {problem}")
            print(f"TEST:SUMMARY setup_fail={len(problems)} oracle_responses=6 "
                  "semantic_conclusions_are_not_acceptance")
            return 1 if problems else 0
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
