#!/usr/bin/env python3
"""Bounded host-only B4 lifetime matrix for the exact RTK-02/05 fixture."""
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
OUT = ROOT / "build/review-20261207b-lifecycle"
SEMANTICS = ROOT / "build/review-20261207-semantics"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

COMPONENTS = ("Header", "Directory", "Applet", "Import", "ConstantPool", "Class",
              "Method", "StaticField", "RefLocation", "Export")
FIXTURE_ROOT = Path(os.environ.get("B4_FIXTURE_ROOT", str(SEMANTICS / "fixture")))
CAP_PATHS = (
    FIXTURE_ROOT / "contract-cap/sio/contract/javacard/contract.cap",
    FIXTURE_ROOT / "service-cap/sio/service/javacard/service.cap",
    FIXTURE_ROOT / "client-cap/sio/client/javacard/client.cap",
)
CLIENT = bytes.fromhex("A00000015100000401")
SERVICE = bytes.fromhex("A00000015100000301")
LABEL = "setup"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def traced_exchange(connection, command, label):
    print(f"APDU:TX phase={LABEL} label={label} hex={command.hex().upper()}", flush=True)
    response = original_exchange(connection, command, label)
    print(f"APDU:RX phase={LABEL} label={label} hex={response.hex().upper()}", flush=True)
    return response


original_exchange = vpcd.exchange
vpcd.exchange = traced_exchange


def cap_components(path: Path):
    with ZipFile(path) as cap:
        names = set(cap.namelist())
        header_name = next(n for n in names if n.endswith("/Header.cap"))
        folder = header_name.rsplit("/", 1)[0]
        components = COMPONENTS + (("Descriptor",) if os.environ.get("B4_INCLUDE_DESCRIPTOR") == "1" else ())
        code = b"".join(cap.read(f"{folder}/{name}.cap") for name in components
                        if f"{folder}/{name}.cap" in names)
        header = cap.read(header_name)
        aid_length = header[12]
        package_aid = header[13:13 + aid_length]
        applet_data = (cap.read(f"{folder}/Applet.cap")
                       if f"{folder}/Applet.cap" in names else b"")
    applets = []
    if applet_data:
        offset = 4
        for _ in range(applet_data[3]):
            length = applet_data[offset]
            offset += 1
            applets.append(applet_data[offset:offset + length])
            offset += length + 2
    return code, package_aid, applets


def select(connection, aid, label):
    command = bytes((0, 0xA4, 4, 0, len(aid))) + aid + b"\x00"
    return vpcd.exchange(connection, command, label)


def require(response, status, label):
    actual = int.from_bytes(response[-2:], "big")
    print(f"ROUTE:STATUS label={label} actual={actual:04X} expected={status:04X}", flush=True)
    if actual != status:
        raise AssertionError(f"{label}: {response.hex().upper()}")


class Session:
    def __init__(self, name, scenario):
        self.name = name
        self.scenario = scenario
        self.memory = OUT / "registries" / f"{name}-{scenario}.bin"
        self.log = ROOT / f"artifacts/logs/review-20261207b-lifecycle-{name}-{scenario}-vpcd.log"
        self.process = None
        self.connection = None
        self.listener = None
        self.restarts = 0

    def start(self, resume=False):
        global LABEL
        LABEL = f"{self.scenario}-start-{self.restarts}"
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        host, port = self.listener.getsockname()
        emulator = SEMANTICS / f"pc-{self.name}/choupi"
        rom = SEMANTICS / f"pc-{self.name}/flash"
        dummy = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
        command = [str(ROOT / "tools/env"), str(emulator), "-m", str(self.memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", vpcd.EMPTY_CARD_AID.hex(),
                   "--rom-mask", str(rom)]
        if resume:
            # PC resume requires a restored selectable applet AID; the empty-card
            # bootstrap AID is intentionally absent once the ISD registry exists.
            command[command.index("--applet-aid") + 1] = CLIENT.hex()
            command.append("--resume")
        else:
            command += ["--package-id", "63", "--cap-code", str(dummy)]
        print(f"RUN:COMMAND phase={LABEL} {shlex.join(command)}", flush=True)
        env = os.environ.copy()
        env["PICO_JCVM_TEST_OBJECT_DELETION"] = os.environ.get("B4_GC_TEST", "1")
        env["PICO_JCVM_HEAP_TRACE"] = os.environ.get("B4_HEAP_TRACE", "1")
        print(f"RUN:ENV mode=diagnostic-host-only PICO_JCVM_TEST_OBJECT_DELETION={env['PICO_JCVM_TEST_OBJECT_DELETION']} "
              f"PICO_JCVM_HEAP_TRACE={env['PICO_JCVM_HEAP_TRACE']}", flush=True)
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(command, cwd=OUT, stdout=log, stderr=log, env=env)
        try:
            self.connection, _ = vpcd.accept_vpcd(self.listener, self.process, 45, self.log, LABEL)
            self.listener.close()
            self.listener = None
            self.connection.settimeout(30)
            vpcd.send_message(self.connection, b"\x01")
            vpcd.send_message(self.connection, b"\x04")
            atr = vpcd.receive_message(self.connection)
            print(f"VPCD:ATR phase={LABEL} hex={atr.hex().upper()}", flush=True)
            if atr != bytes.fromhex("3B800181"):
                raise AssertionError("unexpected ATR")
            require(select(self.connection, vpcd.ISD_AID, "SELECT ISD"), 0x9000, "SELECT ISD")
            self.scp = vpcd.Scp03(self.connection)
            self.scp.authenticate()
            if not resume:
                for path, package in zip(CAP_PATHS, ("contract", "service", "client")):
                    code, package_aid, applets = cap_components(path)
                    vpcd.load_package(self.scp, code, package_aid)
                    if applets:
                        vpcd.install_applet(self.scp, package_aid, applets[0], applets[0])
                    print(f"ROUTE:SETUP package={package} installed sw=9000", flush=True)
            return self
        except Exception:
            self.abort()
            raise

    def stop(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.process is not None:
            self.process.wait(timeout=20)
            print(f"RUN:EXIT phase={LABEL} rc={self.process.returncode}", flush=True)
            if self.process.returncode:
                raise AssertionError(f"emulator rc={self.process.returncode}")
            self.process = None

    def restart(self):
        self.stop()
        self.restarts += 1
        self.start(resume=True)

    def abort(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def reset(self):
        global LABEL
        vpcd.send_message(self.connection, b"\x02")
        vpcd.send_message(self.connection, b"\x04")
        atr = vpcd.receive_message(self.connection)
        print(f"VPCD:CARD_RESET phase={LABEL} atr={atr.hex().upper()}", flush=True)
        if atr != bytes.fromhex("3B800181"):
            raise AssertionError("card reset ATR")


def lifecycle(name, commit):
    global LABEL
    scenario = "commit-lifecycle" if commit else "abort-lifecycle"
    session = Session(name, scenario)
    session.memory.write_bytes(b"")
    Path(f"{session.memory}.cap-registry").unlink(missing_ok=True)
    session.log.unlink(missing_ok=True)
    try:
        session.start()
        LABEL = f"{scenario}-initial"
        require(select(session.connection, CLIENT, "SELECT client"), 0x9000, "SELECT client")
        apdu = bytes.fromhex("8020010000" if commit else "8020000000")
        response = vpcd.exchange(session.connection, apdu, "RTK02 root matrix + GC")
        require(response, 0x9000, "RTK02 root matrix")
        LABEL = f"{scenario}-deselect"
        require(select(session.connection, vpcd.ISD_AID, "DESELECT client to ISD"), 0x9000,
                "deselect to ISD")
        require(select(session.connection, CLIENT, "RESELECT client"), 0x9000, "reselect client")
        vpcd.exchange(session.connection, bytes.fromhex("8022000000"),
                      "DESELECT aliases + 16 distinguishable replacements")
        LABEL = f"{scenario}-reset"
        session.reset()
        require(select(session.connection, CLIENT, "SELECT client after card reset"), 0x9000,
                "select after reset")
        vpcd.exchange(session.connection, bytes.fromhex("8022000000"),
                      "RESET aliases + 16 distinguishable replacements")
        LABEL = f"{scenario}-process-restart"
        session.restart()
        LABEL = f"{scenario}-after-process-restart"
        require(select(session.connection, CLIENT, "SELECT client after process restart"), 0x9000,
                "select after process restart")
        response = vpcd.exchange(session.connection, bytes.fromhex("8022000000"),
                                 "RESTART aliases + 16 distinguishable replacements")
        require(response, 0x9000, "restart reuse query")
        print(f"ROUTE:COMPLETE scenario={scenario} events=abort_or_commit,gc,deselect,reset,restart "
              "replacement_allocations=48", flush=True)
        session.stop()
    finally:
        session.abort()


def delete_reuse(name, mode="abort-instance"):
    global LABEL
    scenario = mode
    session = Session(name, scenario)
    session.memory.write_bytes(b"")
    Path(f"{session.memory}.cap-registry").unlink(missing_ok=True)
    session.log.unlink(missing_ok=True)
    try:
        session.start()
        LABEL = f"{scenario}-instance-delete"
        require(select(session.connection, CLIENT, "SELECT original client"), 0x9000, "select original")
        if mode in ("abort-instance", "abort-related", "commit-instance", "commit-related"):
            commit = mode.startswith("commit")
            require(vpcd.exchange(session.connection,
                                  bytes.fromhex("8020010000" if commit else "8020000000"),
                                  "COMMIT" if commit else "ABORT before DELETE"),
                    0x9000, "root matrix before delete")
            vpcd.exchange(session.connection, bytes.fromhex("8022000000"), "GC before DELETE")
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD"), 0x9000, "select ISD")
        if mode in ("abort-instance", "abort-related", "commit-instance", "commit-related"):
            related = mode.endswith("related")
            target = cap_components(CAP_PATHS[2])[1] if related else CLIENT
            response = vpcd.delete_object(session.scp, target, related,
                                          "DELETE_RELATED client package" if related
                                          else "DELETE client instance")
            require(response, 0x9000, "DELETE target")
            print(f"ROUTE:COMPLETE scenario={scenario} delete_returned=9000", flush=True)
            session.stop()
            return
        require(vpcd.delete_object(session.scp, CLIENT, False, "DELETE clean client instance"),
                0x9000, "delete clean client instance")
        require(select(session.connection, CLIENT, "SELECT deleted client AID"), 0x6A82,
                "deleted AID absent")
        code, package_aid, applets = cap_components(CAP_PATHS[2])
        vpcd.install_applet(session.scp, package_aid, applets[0], applets[0])
        require(select(session.connection, CLIENT, "SELECT reinstalled same client AID"), 0x9000,
                "select reinstalled client")
        vpcd.exchange(session.connection, bytes.fromhex("8022000000"),
                      "NEW INSTANCE null-old-fields + replacements")
        response = vpcd.exchange(session.connection, bytes.fromhex("8020010000"),
                                 "NEW INSTANCE committed replacement graph")
        require(response, 0x9000, "new instance commit")

        LABEL = f"{scenario}-package-replacement"
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD"), 0x9000, "select ISD")
        require(vpcd.delete_object(session.scp, package_aid, True,
                                   "DELETE_RELATED client package"), 0x9000,
                "delete_related client package")
        require(select(session.connection, CLIENT, "SELECT deleted client package AID"), 0x6A82,
                "deleted package AID absent")
        vpcd.load_package(session.scp, code, package_aid)
        vpcd.install_applet(session.scp, package_aid, applets[0], applets[0])
        require(select(session.connection, CLIENT, "SELECT replacement package same AID"), 0x9000,
                "select replacement client")
        response = vpcd.exchange(session.connection, bytes.fromhex("8020010000"),
                                 "REPLACEMENT PACKAGE committed graph + identity")
        require(response, 0x9000, "replacement package commit")

        LABEL = f"{scenario}-service-slot-reuse"
        response = vpcd.exchange(session.connection, bytes.fromhex("8030010000"),
                                 "CACHE fresh-exception SIO proxy")
        require(response, 0x9000, "prime fresh exception SIO")
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD"), 0x9000, "select ISD")
        service_code, service_package, service_applets = cap_components(CAP_PATHS[1])
        require(vpcd.delete_object(session.scp, service_package, True,
                                   "DELETE_RELATED service package"), 0x9000,
                "delete_related service")
        require(select(session.connection, SERVICE, "SELECT deleted service AID"), 0x6A82,
                "deleted service absent")
        filler_cap = ROOT / "build/load-only-static-fixture/tables-cap/lostatic/tables/javacard/tables.cap"
        filler_code, filler_package, filler_applets = vpcd.load_code(filler_cap)
        print(f"RUN:FILLER_CAP path={filler_cap} sha256={sha256(filler_cap)} "
              f"package_aid={filler_package.hex().upper()}", flush=True)
        vpcd.load_package(session.scp, filler_code, filler_package)
        print("ROUTE:SETUP dynamic slot reuse filler loaded into first free package slot", flush=True)
        require(select(session.connection, CLIENT, "SELECT surviving client"), 0x9000,
                "select surviving client")
        vpcd.exchange(session.connection, bytes.fromhex("8030010000"),
                      "STALE SIO PROBE after AID removal and slot reuse")
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD before filler DELETE"), 0x9000,
                "select ISD")
        require(vpcd.delete_object(session.scp, filler_package, False, "DELETE slot filler"),
                0x9000, "delete filler")
        vpcd.load_package(session.scp, service_code, service_package)
        vpcd.install_applet(session.scp, service_package, service_applets[0], service_applets[0])
        require(select(session.connection, CLIENT, "SELECT client after AID reuse"), 0x9000,
                "select client after AID reuse")
        response = vpcd.exchange(session.connection, bytes.fromhex("8030010000"),
                                 "FRESH SERVICE after exact AID + slot reuse")
        require(response, 0x9000, "fresh service after reuse")
        print("ROUTE:COMPLETE scenario=delete-reuse events=delete_instance,delete_related,"
              "package_replacement,AID_reuse,dynamic_slot_reuse,fresh_SIO", flush=True)

        LABEL = f"{scenario}-cleanup"
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD cleanup"), 0x9000,
                "select ISD cleanup")
        for aid in (package_aid, service_package, cap_components(CAP_PATHS[0])[1]):
            response = vpcd.delete_object(session.scp, aid, True, f"CLEANUP {aid.hex().upper()}",
                                          expected_statuses=(0x9000,))
            require(response, 0x9000, "cleanup")
        session.stop()
    finally:
        session.abort()


def small_matrix(name, commit):
    global LABEL
    scenario = "small-commit" if commit else "small-abort"
    session = Session(name, scenario)
    session.memory.write_bytes(b"")
    Path(f"{session.memory}.cap-registry").unlink(missing_ok=True)
    session.log.unlink(missing_ok=True)
    try:
        session.start()
        LABEL = f"{scenario}-setup"
        _, service_package, service_applets = cap_components(CAP_PATHS[1])
        second = bytes.fromhex("A00000015100000302")
        vpcd.install_applet(session.scp, service_package, service_applets[0], second)
        require(select(session.connection, CLIENT, "SELECT small derived client"), 0x9000,
                "select small client")
        LABEL = f"{scenario}-exceptions-nested"
        for apdu, label in (
                ("8030010000", "FRESH exception commit positive control"),
                ("8030000000", "FRESH exception abort control"),
                ("8040010000", "CACHED ISO exception commit"),
                ("8040000000", "CACHED ISO exception abort"),
                ("8041000000", "NESTED SIO commit positive control"),
                ("8042000000", "NESTED SIO second-server root after abort")):
            response = vpcd.exchange(session.connection, bytes.fromhex(apdu), label)
            require(response, 0x9000, label)
        LABEL = f"{scenario}-graph-initial"
        response = vpcd.exchange(session.connection,
                                 bytes.fromhex("8043010000" if commit else "8043000000"),
                                 "INDIRECT GRAPH commit" if commit else "INDIRECT GRAPH abort")
        require(response, 0x9000, "small indirect graph")
        vpcd.exchange(session.connection, bytes.fromhex("8044000000"),
                      "GRAPH + CACHED aliases/owner/type/length/payload/replacements")
        LABEL = f"{scenario}-deselect"
        require(select(session.connection, vpcd.ISD_AID, "DESELECT small client"), 0x9000,
                "deselect small client")
        require(select(session.connection, CLIENT, "RESELECT small client"), 0x9000,
                "reselect small client")
        vpcd.exchange(session.connection, bytes.fromhex("8044000000"),
                      "DESELECT graph + cached lifetime/reuse")
        LABEL = f"{scenario}-reset"
        session.reset()
        require(select(session.connection, CLIENT, "SELECT small client after reset"), 0x9000,
                "select small after reset")
        vpcd.exchange(session.connection, bytes.fromhex("8044000000"),
                      "RESET graph + cached lifetime/reuse")
        LABEL = f"{scenario}-restart"
        session.restart()
        LABEL = f"{scenario}-after-restart"
        require(select(session.connection, CLIENT, "SELECT small client after restart"), 0x9000,
                "select small after restart")
        response = vpcd.exchange(session.connection, bytes.fromhex("8044000000"),
                                 "RESTART graph + cached lifetime/reuse")
        require(response, 0x9000, "small restart")
        print("ROUTE:COMPLETE small nested_sio=1 library_static=1 cached_fresh=1 "
              "indirect_graph=1 replacements=48", flush=True)
        session.stop()
    finally:
        session.abort()


def derived_matrix(name, commit):
    global LABEL
    scenario = "derived-commit" if commit else "derived-abort"
    session = Session(name, scenario)
    session.memory.write_bytes(b"")
    Path(f"{session.memory}.cap-registry").unlink(missing_ok=True)
    session.log.unlink(missing_ok=True)
    try:
        session.start()
        LABEL = f"{scenario}-setup"
        service_code, service_package, service_applets = cap_components(CAP_PATHS[1])
        second = bytes.fromhex("A00000015100000302")
        vpcd.install_applet(session.scp, service_package, service_applets[0], second)
        require(select(session.connection, CLIENT, "SELECT derived client"), 0x9000,
                "select derived client")
        LABEL = f"{scenario}-exception-library-nested"
        response = vpcd.exchange(session.connection, bytes.fromhex("8074000000"),
                                 "CACHED ISO + fresh VM exception propagation")
        require(response, 0x9000, "cached/fresh exceptions")
        response = vpcd.exchange(session.connection, bytes.fromhex("8077000000"),
                                 "FRESH non-JCRE local exception after abort")
        require(response, 0x9000, "fresh exception abort")
        vpcd.exchange(session.connection, bytes.fromhex("8070000000"),
                      "LIBRARY STATIC cross-context read negative control")
        vpcd.exchange(session.connection, bytes.fromhex("8076000000"),
                      "LIBRARY STATIC server allocation / client owner check")
        response = vpcd.exchange(session.connection, bytes.fromhex("807C000000"),
                                 "NESTED SIO commit positive control")
        require(response, 0x9000, "nested commit")
        response = vpcd.exchange(session.connection, bytes.fromhex("807B000000"),
                                 "NESTED SIO second-server root after abort")
        require(response, 0x9000, "nested abort")
        LABEL = f"{scenario}-graph-initial"
        response = vpcd.exchange(session.connection,
                                 bytes.fromhex("8079010000" if commit else "8079000000"),
                                 "INDIRECT GRAPH commit" if commit else "INDIRECT GRAPH abort")
        require(response, 0x9000, "indirect graph root matrix")
        vpcd.exchange(session.connection, bytes.fromhex("807A000000"),
                      "GRAPH aliases + owner + 16 replacements")
        LABEL = f"{scenario}-deselect"
        require(select(session.connection, vpcd.ISD_AID, "DESELECT derived client"), 0x9000,
                "deselect derived client")
        require(select(session.connection, CLIENT, "RESELECT derived client"), 0x9000,
                "reselect derived client")
        vpcd.exchange(session.connection, bytes.fromhex("807A000000"),
                      "DESELECT graph identity/owner/type/length/payload/reuse")
        LABEL = f"{scenario}-reset"
        session.reset()
        require(select(session.connection, CLIENT, "SELECT derived client after reset"), 0x9000,
                "select derived after reset")
        vpcd.exchange(session.connection, bytes.fromhex("807A000000"),
                      "RESET graph identity/owner/type/length/payload/reuse")
        LABEL = f"{scenario}-restart"
        session.restart()
        LABEL = f"{scenario}-after-restart"
        require(select(session.connection, CLIENT, "SELECT derived client after restart"), 0x9000,
                "select derived after restart")
        response = vpcd.exchange(session.connection, bytes.fromhex("807A000000"),
                                 "RESTART graph identity/owner/type/length/payload/reuse")
        require(response, 0x9000, "derived restart query")
        print("ROUTE:COMPLETE derived nested_sio=1 library_static=1 cached_fresh_exceptions=1 "
              "indirect_graph=1 replacements=48", flush=True)
        session.stop()
    finally:
        session.abort()


def service_reuse(name, prime):
    global LABEL
    scenario = "service-reuse-primed" if prime else "service-reuse-clean"
    session = Session(name, scenario)
    session.memory.write_bytes(b"")
    Path(f"{session.memory}.cap-registry").unlink(missing_ok=True)
    session.log.unlink(missing_ok=True)
    try:
        session.start()
        LABEL = scenario
        client_code, client_package, _ = cap_components(CAP_PATHS[2])
        service_code, service_package, service_applets = cap_components(CAP_PATHS[1])
        if prime:
            require(select(session.connection, CLIENT, "SELECT client"), 0x9000, "select client")
            require(vpcd.exchange(session.connection, bytes.fromhex("8030010000"),
                                  "CACHE fresh-exception SIO proxy"),
                    0x9000, "prime fresh exception")
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD"), 0x9000, "select ISD")
        require(vpcd.delete_object(session.scp, service_package, True,
                                   "DELETE_RELATED service package"),
                0x9000, "delete_related service")
        require(select(session.connection, SERVICE, "SELECT deleted service AID"), 0x6A82,
                "deleted service absent")
        filler_cap = ROOT / "build/load-only-static-fixture/tables-cap/lostatic/tables/javacard/tables.cap"
        filler_code, filler_package, _ = vpcd.load_code(filler_cap)
        print(f"RUN:FILLER_CAP path={filler_cap} sha256={sha256(filler_cap)}", flush=True)
        vpcd.load_package(session.scp, filler_code, filler_package)
        print("ROUTE:SETUP dynamic slot reuse filler loaded in freed service slot", flush=True)
        require(select(session.connection, CLIENT, "SELECT surviving client"), 0x9000,
                "select surviving client")
        vpcd.exchange(session.connection, bytes.fromhex("8030010000"),
                      "STALE SIO PROBE after AID removal and slot reuse")
        require(select(session.connection, vpcd.ISD_AID, "SELECT ISD"), 0x9000, "select ISD")
        require(vpcd.delete_object(session.scp, filler_package, False, "DELETE slot filler"),
                0x9000, "delete filler")
        vpcd.load_package(session.scp, service_code, service_package)
        vpcd.install_applet(session.scp, service_package, service_applets[0], service_applets[0])
        require(select(session.connection, CLIENT, "SELECT client after exact AID reuse"), 0x9000,
                "select after exact AID reuse")
        require(vpcd.exchange(session.connection, bytes.fromhex("8030010000"),
                              "FRESH SERVICE after AID and dynamic slot reuse"),
                0x9000, "fresh service")
        print("ROUTE:COMPLETE service_delete_related=9000 AID_reuse=valid dynamic_slot_reuse=valid",
              flush=True)
        session.stop()
    finally:
        session.abort()


def main():
    if len(sys.argv) != 4:
        raise RuntimeError("usage: run-original.py COMMIT NAME abort-lifecycle|commit-lifecycle|delete-reuse|abort-instance|abort-related|commit-instance|commit-related")
    commit, name, scenario = sys.argv[1:]
    print(f"RUN:SOURCE commit={commit} mode=host-vpcd-only profile=max_crypto", flush=True)
    for path in (SEMANTICS / f"pc-{name}/choupi", SEMANTICS / f"pc-{name}/flash", *CAP_PATHS):
        print(f"RUN:ARTIFACT path={path} sha256={sha256(path)}", flush=True)
    if scenario.startswith("small-"):
        small_matrix(name, scenario == "small-commit")
    elif scenario in ("derived-abort", "derived-commit"):
        derived_matrix(name, scenario == "derived-commit")
    elif scenario == "delete-reuse":
        delete_reuse(name, "package-reuse")
    elif scenario in ("service-reuse-clean", "service-reuse-primed"):
        service_reuse(name, scenario.endswith("primed"))
    elif scenario.endswith("instance") or scenario.endswith("related"):
        delete_reuse(name, scenario)
    else:
        lifecycle(name, scenario == "commit-lifecycle")
    print("TEST:SUMMARY host_only=1 setup_fail=0 raw_apdus_logged=1 acceptance=0", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"TEST:FAIL phase={LABEL} error={type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
