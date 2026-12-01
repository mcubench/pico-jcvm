#!/usr/bin/env python3
"""LIBRARY-EMPTY-METHOD-LOAD: GP LOAD accepts a valid library CAP whose only
member is an interface, so its Method component holds no methods, and the
package can then be deleted. Runs the PC emulator (build/choupi-pc) via VPCD."""
from __future__ import annotations

import socket
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import sio_cross_aid_vpcd_test as sio  # noqa: E402

CAP_ORDER = ("Header", "Directory", "Import", "Applet", "Class", "Method",
             "StaticField", "Export", "ConstantPool", "RefLocation")
DIRECTORY_INDEX = {"Header": 0, "Directory": 1, "Applet": 2, "Import": 3,
                   "ConstantPool": 4, "Class": 5, "Method": 6, "StaticField": 7,
                   "RefLocation": 8, "Export": 9, "Descriptor": 10}


def component(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + struct.pack(">H", len(payload)) + payload


def assemble(components: dict[str, bytes]) -> bytes:
    """Load image with Directory sizes and applet count matching the parts."""
    directory = bytearray(components["Directory"])
    for name, index in DIRECTORY_INDEX.items():
        size = len(components[name]) - 3 if name in components else 0
        struct.pack_into(">H", directory, 3 + index * 2, size)
    directory[3 + 22 + 6 + 1] = components["Applet"][3] if "Applet" in components else 0
    parts = dict(components, Directory=bytes(directory))
    return b"".join(parts[name] for name in CAP_ORDER if name in parts)


def malformed_variants(cap: Path, package_aid: bytes) -> dict[str, bytes]:
    """Empty-Method CAPs that reference the empty component; LOAD must refuse."""
    with ZipFile(cap) as archive:
        base = {name.rsplit("/", 1)[1][:-4]: archive.read(name)
                for name in archive.namelist() if name.endswith(".cap")}
    applet = package_aid + b"\x01"
    return {name: assemble(dict(base, **change)) for name, change in {
        "method_size0": {"Method": bytes.fromhex("070000")},
        "handler_into_empty": {"Method": component(7, bytes.fromhex("01000100010001"))},
        "handler_huge": {"Method": component(7, bytes.fromhex("0100097fff0009"))},
        "export_static_method": {"Export": component(10, bytes.fromhex("01000000010001"))},
        "cp_internal_static_ref": {"ConstantPool": component(5, bytes.fromhex("000106000001"))},
        "applet_install_offset_1": {"Applet": component(
            3, bytes([1, len(applet)]) + applet + b"\x00\x01")},
        # APPLET-INSTALL-OFFSET-FFFF: 0xFFFF ("inherited") is valid only in a
        # Class virtual method table, never as an applet install method.
        "applet_install_offset_ffff": {"Applet": component(
            3, bytes([1, len(applet)]) + applet + b"\xff\xff")},
    }.items()}


def main() -> int:
    vpcd.ensure_algtest_load_code(ROOT)
    subprocess.run([str(ROOT / "tools/build-interface-only-library-fixture")],
                   cwd=ROOT, check=True, timeout=300)
    build = ROOT / "build/interface-only-library"
    code, package_aid, applets = sio.cap_components(build / "out/ifonly/javacard/ifonly.cap")
    if applets:
        raise RuntimeError("fixture unexpectedly has an applet")
    malformed = malformed_variants(build / "out/ifonly/javacard/ifonly.cap", package_aid)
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
            any_status = tuple(range(0x6000, 0x10000))
            for name, image in malformed.items():
                status = vpcd.load_package(scp, image, package_aid, any_status)[-2:]
                if status != b"\x6a\x80":
                    raise RuntimeError(f"LOAD of malformed {name} returned "
                                       f"{status.hex().upper()}, expected 6A80")
                print(f"TEST:PASS LOAD rejects empty-Method variant {name}")
            vpcd.load_package(scp, code, package_aid)
            vpcd.delete_object(scp, package_aid, False, "DELETE after rejections")
            print("TEST:PASS card manager loads the valid library after the rejections")
            print(f"TEST:SUMMARY pass={3 + len(malformed)} fail=0")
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
