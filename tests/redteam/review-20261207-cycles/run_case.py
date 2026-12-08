#!/usr/bin/env python3
"""Bounded host/VPCD Phase 6 import-cycle regression cases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/review-20261207-cycles"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

ANY = tuple(range(0x6000, 0x10000))
MANIFEST = json.loads((OUT / "fixture-manifest.json").read_text())
AIDS = MANIFEST["aids"]
PHASE = "setup"


def traced_exchange(connection, command, label):
    print(f"APDU:TX phase={PHASE} label={label} hex={command.hex().upper()}", flush=True)
    response = original_exchange(connection, command, label)
    print(f"APDU:RX phase={PHASE} label={label} hex={response.hex().upper()}", flush=True)
    return response


original_exchange = vpcd.exchange
vpcd.exchange = traced_exchange


def sw(response):
    return int.from_bytes(response[-2:], "big")


def require(actual, expected, label):
    if isinstance(expected, int):
        expected = (expected,)
    print(f"CASE:STATUS phase={PHASE} label={label} actual={actual:04X} "
          f"expected={','.join(f'{item:04X}' for item in expected)}", flush=True)
    if actual not in expected:
        raise AssertionError(f"{label}: got {actual:04X}, expected {expected}")


def identity(source):
    commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    binary = source / "build/choupi-pc/choupi"
    rom = source / "build/choupi-pc/flash"
    print(f"BUILD:IDENTITY source={source} commit={commit} "
          f"choupi_sha256={hashlib.sha256(binary.read_bytes()).hexdigest()} "
          f"rom_sha256={hashlib.sha256(rom.read_bytes()).hexdigest()}", flush=True)


class Session:
    def __init__(self, case, source, fresh):
        self.case = case
        self.memory = OUT / "registries" / f"{case}.bin"
        self.memory.parent.mkdir(exist_ok=True)
        if fresh:
            self.memory.write_bytes(b"")
            Path(f"{self.memory}.cap-registry").unlink(missing_ok=True)
        self.source = source
        self.log = ROOT / f"artifacts/logs/review-20261207-cycles-{case}-emulator.log"
        self.process = None
        self.connection = None

    def start(self, phase):
        global PHASE
        PHASE = phase
        identity(self.source)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        command = [str(self.source / "tools/env"), str(self.source / "build/choupi-pc/choupi"),
                   "-m", str(self.memory), "-s", "--vpcd",
                   f"127.0.0.1:{listener.getsockname()[1]}", "--applet-aid",
                   vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63", "--cap-code",
                   str(OUT / "dummy-load-code.bin"), "--rom-mask",
                   str(self.source / "build/choupi-pc/flash")]
        print(f"EMULATOR:COMMAND phase={phase} argv={shlex.join(command)}", flush=True)
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(command, cwd=self.source, stdout=log, stderr=log,
                                            start_new_session=True)
        try:
            self.connection, _ = vpcd.accept_vpcd(listener, self.process, 30, self.log, phase)
            listener.close()
            self.connection.settimeout(30)
            vpcd.send_message(self.connection, b"\x01")
            vpcd.send_message(self.connection, b"\x04")
            atr = vpcd.receive_message(self.connection)
            if atr != bytes.fromhex("3B800181"):
                raise AssertionError(f"ATR {atr.hex().upper()}")
            response = vpcd.exchange(self.connection, bytes.fromhex("00A4040000"), "SELECT ISD")
            require(sw(response), 0x9000, "SELECT ISD")
            self.scp = vpcd.Scp03(self.connection)
            self.scp.authenticate()
            print(f"EMULATOR:READY phase={phase} select=9000 authenticate=9000", flush=True)
            return self
        except Exception:
            listener.close()
            self.abort()
            raise

    def stop(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.process is not None:
            self.process.wait(timeout=20)
            print(f"EMULATOR:EXIT phase={PHASE} rc={self.process.returncode}", flush=True)
            if self.process.returncode != 0:
                raise AssertionError(f"emulator exit {self.process.returncode}")
            self.process = None

    def abort(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def load(self, image, aid, label):
        response = vpcd.load_package(self.scp, (OUT / "fixtures" / image).read_bytes(),
                                     bytes.fromhex(aid), ANY)
        print(f"CASE:LOAD phase={PHASE} label={label} image={image} aid={aid} sw={sw(response):04X}",
              flush=True)
        return sw(response)

    def delete(self, aid, related, label):
        response = vpcd.delete_object(self.scp, bytes.fromhex(aid), related, label, ANY)
        status = sw(response)
        print(f"CASE:DELETE phase={PHASE} label={label} aid={aid} "
              f"p2={0x80 if related else 0:02X} sw={status:04X}", flush=True)
        return status

    def packages(self, aids, label):
        data = vpcd.get_status(self.scp, 0x20)
        counts = {aid: data.count(bytes.fromhex(aid)) for aid in aids}
        print(f"CASE:REGISTRY phase={PHASE} label={label} bytes={len(data)} "
              f"counts={json.dumps(counts, sort_keys=True)} sw=9000", flush=True)
        return counts

    def instances(self, aid, label):
        data = vpcd.get_status(self.scp, 0x40)
        count = data.count(bytes.fromhex(aid))
        print(f"CASE:INSTANCES phase={PHASE} label={label} aid={aid} count={count} "
              f"bytes={len(data)} sw=9000", flush=True)
        return count

    def independent(self, label):
        aid = AIDS["independent"]
        require(self.load("independent.bin", aid, f"independent LOAD after {label}"), 0x9000,
                f"independent LOAD after {label}")
        require(self.delete(aid, False, f"independent DELETE after {label}"), 0x9000,
                f"independent DELETE after {label}")
        counts = self.packages([aid], f"independent control complete after {label}")
        if counts[aid] != 0:
            raise AssertionError("independent package remained registered")


def cycle_case(session, length):
    global PHASE
    aids = AIDS[f"cycle{length}"]
    watched = aids + [AIDS["independent"]]
    session.start(f"fixed-cycle{length}")
    for index, aid in enumerate(aids):
        expected = (0x6A80, 0x6985) if index == length - 1 else 0x9000
        require(session.load(f"cycle{length}-{chr(65 + index)}.bin", aid,
                             f"cycle{length} member {chr(65 + index)}"), expected,
                f"cycle{length} member {chr(65 + index)}")
    counts = session.packages(watched, f"cycle{length} closer rejected")
    if any(counts[aid] != 1 for aid in aids[:-1]) or counts[aids[-1]] != 0:
        raise AssertionError(f"cycle{length} registry differs after rejection")
    session.independent(f"cycle{length} LOAD rejection")
    external = None
    if length == 3:
        external = AIDS["external"]
        watched.append(external)
        require(session.load("external.bin", external, "external incoming dependent"), 0x9000,
                "external incoming dependent LOAD")
        for related in (False, True):
            p2 = "80" if related else "00"
            require(session.delete(aids[0], related, f"dependency protection P2={p2}"), 0x6985,
                    f"dependency protection P2={p2}")
            counts = session.packages(watched, f"after dependency rejection P2={p2}")
            if any(counts[aid] != 1 for aid in aids[:-1] + [external]) or counts[aids[-1]] != 0:
                raise AssertionError("dependency rejection changed package registry")
            session.independent(f"external dependent DELETE rejection P2={p2}")
        require(session.delete(external, False, "remove external dependent"), 0x9000,
                "remove external dependent")
    for aid in aids[:-1]:
        require(session.delete(aid, False, f"cleanup {aid}"), 0x9000, f"cleanup {aid}")
    counts = session.packages(watched, "clean before restart")
    if any(counts.values()):
        raise AssertionError("registry not clean before restart")
    session.stop()
    session.start(f"fixed-cycle{length}-restart")
    counts = session.packages(watched, "clean after restart")
    if any(counts.values()):
        raise AssertionError("registry not clean after restart")
    session.stop()
    print(f"CASE:PASS cycle{length}=rejected independent=recovered "
          f"external_dependent={'protected' if external else 'not_applicable'} registry=clean", flush=True)


def instance_case(session):
    session.start("fixed-instance")
    aids = AIDS["cycle3"]
    external = AIDS["instance-X"]
    applet = AIDS["instance-applet"]
    watched = aids + [external, AIDS["independent"]]
    for index, aid in enumerate(aids[:-1]):
        require(session.load(f"cycle3-{chr(65 + index)}.bin", aid,
                             f"instance chain member {chr(65 + index)}"), 0x9000,
                f"instance chain member {chr(65 + index)}")
    require(session.load("instance-X.bin", external, "installed external dependent X"), 0x9000,
            "installed external dependent X LOAD")
    response = vpcd.install_applet(session.scp, bytes.fromhex(external), bytes.fromhex(applet),
                                   bytes.fromhex(applet), ANY)
    print(f"CASE:INSTALL phase={PHASE} package={external} instance={applet} sw={sw(response):04X}", flush=True)
    require(sw(response), 0x9000, "external dependent INSTALL")
    if session.instances(applet, "after INSTALL") != 1:
        raise AssertionError("installed instance not registered")
    require(session.load("cycle3-C.bin", aids[-1], "cycle3 closer with installed external dependent"),
            (0x6A80, 0x6985), "cycle3 closer with installed external dependent")
    counts = session.packages(watched, "after instance cycle rejection")
    if counts[aids[0]] != 1 or counts[aids[1]] != 1 or counts[aids[2]] != 0 or counts[external] != 1:
        raise AssertionError("instance package registry changed unexpectedly")
    session.independent("instance cycle LOAD rejection")
    require(session.delete(aids[0], True, "delete_related target protected by installed dependent"), 0x6985,
            "delete_related target protected by installed dependent")
    require(session.delete(external, False, "DELETE external package with installed instance"), 0x6985,
            "DELETE external package with installed instance")
    session.independent("installed-instance and dependent DELETE rejections")
    require(session.delete(external, True, "DELETE external package and related installed instance"), 0x9000,
            "delete_related external package cleanup")
    for aid in aids[:-1]:
        require(session.delete(aid, False, f"cleanup {aid}"), 0x9000, f"cleanup {aid}")
    counts = session.packages(watched, "after delete_related")
    if any(counts.values()) or session.instances(applet, "after delete_related") != 0:
        raise AssertionError("delete_related left package or instance")
    session.stop()
    session.start("fixed-instance-restart")
    if any(session.packages(watched, "restart clean").values()) or session.instances(applet, "restart clean") != 0:
        raise AssertionError("restart registry not clean")
    session.stop()
    print("CASE:PASS instance_cycle=rejected dependent_delete=6985 instance_plain_delete=6985 "
          "delete_related=9000 registry=clean", flush=True)


def upgrade_case(fixed, vulnerable):
    session = Session("upgrade", vulnerable, True)
    aids = AIDS["cycle3"]
    watched = aids + [AIDS["independent"]]
    session.start("vulnerable-create-legacy-cycle3")
    for index, aid in enumerate(aids):
        require(session.load(f"cycle3-{chr(65 + index)}.bin", aid,
                             f"VULNERABLE admitted member {chr(65 + index)}"), 0x9000,
                f"VULNERABLE admitted member {chr(65 + index)}")
    counts = session.packages(watched, "VULNERABLE admitted cycle3")
    if any(counts[aid] != 1 for aid in aids):
        raise AssertionError("vulnerable cycle not fully registered")
    print("UPGRADE:VULNERABLE_ADMISSION cycle3 admitted on vulnerable binary only", flush=True)
    session.stop()
    session.source = fixed
    session.start("fixed-reopen-legacy-cycle3")
    counts = session.packages(watched, "fixed reopened vulnerable registry")
    if any(counts[aid] != 1 for aid in aids):
        raise AssertionError("fixed reopen did not preserve legacy registry")
    for related in (False, True):
        p2 = "80" if related else "00"
        require(session.delete(aids[-1], related, f"legacy cycle DELETE P2={p2}"), 0x6985,
                f"legacy cycle DELETE P2={p2}")
        session.independent(f"legacy cycle DELETE rejection P2={p2} after fixed reopen")
    counts = session.packages(watched, "fixed legacy cycle remains isolated")
    if any(counts[aid] != 1 for aid in aids) or counts[AIDS["independent"]] != 0:
        raise AssertionError("fixed reopen lost a legacy or control package")
    session.stop()
    print("UPGRADE:RESULT vulnerable_admission=true fixed_reopen=true legacy_cycle_reclaimable=false "
          "independent_load_delete=true registry=legacy_cycle_only", flush=True)
    print("CASE:PASS upgrade isolated host registry assessed; no fixed LOAD rejection claimed", flush=True)


def upgrade_instance_case(fixed, vulnerable):
    session = Session("upgrade-instance", vulnerable, True)
    client = AIDS["legacy-client"]
    tables = AIDS["legacy-tables"]
    applet = AIDS["legacy-applet"]
    watched = [client, tables, AIDS["independent"]]
    session.start("vulnerable-create-installed-cycle2")
    require(session.load("legacy-client.bin", client, "VULNERABLE legacy client LOAD"), 0x9000,
            "VULNERABLE legacy client LOAD")
    require(session.load("legacy-tables-cycle.bin", tables, "VULNERABLE cycle-closing tables LOAD"),
            0x9000, "VULNERABLE cycle-closing tables LOAD")
    response = vpcd.install_applet(session.scp, bytes.fromhex(client), bytes.fromhex(applet),
                                   bytes.fromhex(applet), ANY)
    print(f"UPGRADE:VULNERABLE_INSTALL package={client} instance={applet} sw={sw(response):04X}", flush=True)
    require(sw(response), 0x9000, "VULNERABLE client INSTALL")
    if session.instances(applet, "VULNERABLE installed instance") != 1:
        raise AssertionError("vulnerable instance was not registered")
    session.stop()
    session.source = fixed
    session.start("fixed-reopen-installed-cycle2")
    counts = session.packages(watched, "fixed reopened installed cycle")
    if counts[client] != 1 or counts[tables] != 1 or session.instances(applet, "fixed reopened") != 1:
        raise AssertionError("fixed reopen lost legacy package or installed instance")
    require(session.delete(client, False, "legacy client plain DELETE with instance"), 0x6985,
            "legacy client plain DELETE with instance")
    require(session.delete(client, True, "legacy client delete_related blocked by incoming import"), 0x6985,
            "legacy client delete_related blocked by incoming import")
    session.independent("fixed legacy installed-cycle DELETE rejections")
    counts = session.packages(watched, "fixed installed legacy state retained")
    if counts[client] != 1 or counts[tables] != 1 or counts[AIDS["independent"]] != 0:
        raise AssertionError("fixed legacy instance case lost a package")
    if session.instances(applet, "fixed installed legacy state retained") != 1:
        raise AssertionError("fixed legacy instance case lost the instance")
    session.stop()
    print("UPGRADE:INSTANCE_RESULT vulnerable_install=true fixed_reopen=true plain_delete=6985 "
          "delete_related=6985 independent_load_delete=true", flush=True)
    print("CASE:PASS upgrade-instance isolated host registry; no fixed LOAD rejection claimed", flush=True)


def install_control(session):
    session.start("fixed-install-control")
    package = AIDS["instance-X"]
    applet = AIDS["instance-applet"]
    require(session.load("applet-control.bin", package, "unmodified lookup control"), 0x9000,
            "unmodified lookup LOAD")
    response = vpcd.install_applet(session.scp, bytes.fromhex(package), bytes.fromhex(applet),
                                   bytes.fromhex(applet), ANY)
    print(f"CONTROL:INSTALL sw={sw(response):04X}", flush=True)
    require(sw(response), 0x9000, "unmodified lookup INSTALL")
    require(session.delete(package, False, "unmodified lookup plain package DELETE"), 0x6985,
            "unmodified lookup plain package DELETE")
    session.independent("unmodified installed-instance DELETE rejection")
    if session.instances(applet, "control instance retained") != 1:
        raise AssertionError("plain DELETE removed installed control instance")
    require(session.delete(package, True, "unmodified lookup delete_related"), 0x9000,
            "unmodified lookup delete_related")
    if session.packages([package], "control final packages")[package] != 0:
        raise AssertionError("delete_related left control package")
    if session.instances(applet, "control final instances") != 0:
        raise AssertionError("delete_related left control instance")
    session.stop()
    print("CONTROL:PASS install=9000 plain_delete=6985 independent=9000 delete_related=9000", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", choices=("cycle3", "cycle4", "instance", "upgrade", "upgrade-instance", "install-control"), required=True)
    parser.add_argument("--fixed", type=Path, required=True)
    parser.add_argument("--vulnerable", type=Path)
    args = parser.parse_args()
    print(f"HARNESS sha256={hashlib.sha256(Path(__file__).read_bytes()).hexdigest()} "
          f"vpcd_helper_sha256={hashlib.sha256(Path(vpcd.__file__).read_bytes()).hexdigest()}", flush=True)
    if args.case in ("upgrade", "upgrade-instance"):
        if args.vulnerable is None:
            parser.error("upgrade requires --vulnerable")
        if args.case == "upgrade":
            upgrade_case(args.fixed, args.vulnerable)
        else:
            upgrade_instance_case(args.fixed, args.vulnerable)
    else:
        session = Session(args.case, args.fixed, True)
        try:
            if args.case == "instance":
                instance_case(session)
            elif args.case == "install-control":
                install_control(session)
            else:
                cycle_case(session, int(args.case[-1]))
        finally:
            session.abort()
    print(f"CASE:SUMMARY case={args.case} failures=0", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"CASE:FAIL {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        raise SystemExit(1)
