#!/usr/bin/env python3
"""Host-only GlobalPlatform state matrix through raw VPCD (no PC/SC)."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / "build/review-20261207b-gpstate"
LOGS = ROOT / "artifacts/logs"
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

APDU_LOG = LOGS / "review-20261207b-gpstate-apdu.log"
CASE_LOG = LOGS / "review-20261207b-gpstate-cases.jsonl"
DEFAULT_KEY = vpcd.STATIC_KEY
NEW_KEY = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
BASE_CAP = (Path(__file__).resolve().parents[3] / "build/lookup-aid-fixture/cap/lookup/javacard/lookup.cap")
TARGET_CAP = ROOT / "tests/fixtures/external/javacard-api/provided-20261107/caps/AlgTestApiMulti_305.cap"
BASE_CODE, BASE_PACKAGE, BASE_APPLETS = vpcd.load_code(BASE_CAP)
TARGET_CODE, TARGET_PACKAGE, TARGET_APPLETS = vpcd.load_code(TARGET_CAP)
BASE_INSTANCE = BASE_APPLETS[0]
TARGET_INSTANCE = TARGET_APPLETS[0]
TARGET_BLOCKS = [chunk for offset in range(0, len(b"\xc4" + vpcd.ber_length(len(TARGET_CODE)) + TARGET_CODE), 239)
                 for chunk in [(b"\xc4" + vpcd.ber_length(len(TARGET_CODE)) + TARGET_CODE)[offset:offset + 239]]]
STATE = {"case": "bootstrap", "seq": 0}


def log_event(kind, **fields):
    with CASE_LOG.open("a") as out:
        out.write(json.dumps({"kind": kind, "case": STATE["case"], **fields}, sort_keys=True) + "\n")


_original_exchange = vpcd.exchange


def traced_exchange(connection, command, label):
    STATE["seq"] += 1
    seq = STATE["seq"]
    started = time.monotonic()
    try:
        response = _original_exchange(connection, command, label)
    except Exception as exc:
        with APDU_LOG.open("a") as out:
            out.write(f"APDU {seq:06d} case={STATE['case']} label={label} C={command.hex().upper()} ERROR={type(exc).__name__}:{exc}\n")
        log_event("apdu", seq=seq, label=label, command=command.hex().upper(), error=str(exc))
        raise
    elapsed = time.monotonic() - started
    with APDU_LOG.open("a") as out:
        out.write(f"APDU {seq:06d} case={STATE['case']} label={label} C={command.hex().upper()} R={response.hex().upper()} SW={response[-2:].hex().upper()} seconds={elapsed:.6f}\n")
    log_event("apdu", seq=seq, label=label, command=command.hex().upper(), response=response.hex().upper(), sw=response[-2:].hex().upper(), seconds=round(elapsed, 6))
    return response


vpcd.exchange = traced_exchange


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def aes_ecb(key, block):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)


def select(connection, aid=None, label="SELECT"):
    command = bytes.fromhex("00A4040000") if aid is None else bytes((0, 0xA4, 4, 0, len(aid))) + aid + b"\x00"
    response = vpcd.exchange(connection, command, label)
    require(response[-2:] == b"\x90\x00", f"{label}: {response.hex().upper()}")
    return response


class Auth(vpcd.Scp03):
    def __init__(self, connection, key=DEFAULT_KEY):
        super().__init__(connection)
        self.key = key
        self.security_level = 1
        self.auth_command = None

    def authenticate(self, expected=True):
        host_challenge = bytes.fromhex("0123456789ABCDEF")
        init_command = bytes.fromhex("8050000008") + host_challenge + b"\x00"
        response = vpcd.exchange(self.connection, init_command, "INITIALIZE UPDATE")
        require(response[-2:] == b"\x90\x00" and len(response) == 31,
                f"INITIALIZE UPDATE: {response.hex().upper()}")
        context = host_challenge + response[13:21]
        self.session_mac = vpcd.scp03_kdf(self.key, 0x06, context, 128)
        self.session_enc = vpcd.scp03_kdf(self.key, 0x04, context, 128)
        cryptogram = vpcd.scp03_kdf(self.session_mac, 0x01, context, 64)[:8]
        header = bytes((0x84, 0x82, self.security_level, 0, 0x10))
        full_mac = vpcd.aes_cmac(self.session_mac, self.chaining_value + header + cryptogram)
        self.chaining_value = full_mac
        self.auth_command = header + cryptogram + full_mac[:8] + b"\x00"
        result = vpcd.exchange(self.connection, self.auth_command, "EXTERNAL AUTHENTICATE")
        if expected:
            require(result[-2:] == b"\x90\x00", f"authentication: {result.hex().upper()}")
        return result

    def encrypted_command(self, ins, p1, p2, plaintext, label, expected=(0x9000,)):
        require(self.security_level & 2, "C-DECRYPTION not active")
        padded = plaintext + b"\x80"
        padded += bytes((-len(padded)) % 16)
        counter = (1).to_bytes(16, "big")
        icv = aes_ecb(self.session_enc, counter)
        encryptor = Cipher(algorithms.AES(self.session_enc), modes.CBC(icv)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        self.encryption_counter = 1
        return command_with_mac(self, ins, p1, p2, ciphertext, label, expected)


def command_with_mac(scp, ins, p1, p2, data, label, expected=(0x9000, 0x6310), advance=True):
    lc = len(data) + 8
    header = bytes((0x84, ins, p1, p2, lc))
    full_mac = vpcd.aes_cmac(scp.session_mac, scp.chaining_value + header + data)
    command = header + data + full_mac[:8] + b"\x00"
    response = vpcd.exchange(scp.connection, command, label)
    if advance:
        scp.chaining_value = full_mac
    status = int.from_bytes(response[-2:], "big")
    require(status in expected, f"{label}: expected={expected} actual={response.hex().upper()}")
    return response, command


# Since 08f1337e (extended APDUs in the card manager) a protected command whose
# Lc does not match its length is a framing error: 6700, nothing runs and the
# session stays open. A well-framed command with a bad MAC stays 6982.
def bad_short_lc(scp, delta, label, expected=b"\x69\x82"):
    data = bytes.fromhex("4F00")
    logical_lc = len(data) + 8
    header = bytes((0x84, 0xF2, 0x80, 0x02, logical_lc))
    full_mac = vpcd.aes_cmac(scp.session_mac, scp.chaining_value + header + data)
    wire = bytearray(header + data + full_mac[:8] + b"\x00")
    wire[4] = (logical_lc + delta) & 0xFF
    response = vpcd.exchange(scp.connection, bytes(wire), label)
    require(response[-2:] == expected, f"{label}: {response.hex().upper()}")


def extended_secure_frame(scp, inconsistent=False):
    expected = b"\x67\x00" if inconsistent else b"\x69\x82"
    data = bytes.fromhex("4F00")
    short_header = bytes.fromhex("84F280020A")
    mac = vpcd.aes_cmac(scp.session_mac, scp.chaining_value + short_header + data)[:8]
    declared = len(data) + len(mac) + (1 if inconsistent else 0)
    command = bytes.fromhex("84F2800200") + declared.to_bytes(2, "big") + data + mac + b"\x00\x00"
    response = vpcd.exchange(scp.connection, command, "extended protected GET STATUS" + (" inconsistent Lc" if inconsistent else ""))
    require(response[-2:] == expected, f"extended frame: {response.hex().upper()}")


def start_load(scp):
    init = vpcd.lv(TARGET_PACKAGE) + vpcd.lv(vpcd.ISD_AID) + b"\x00\x00\x00"
    scp.command(0xE6, 2, 0, init, "LOAD init")


def block(scp, number, final=False, expected=(0x9000, 0x6310)):
    return scp.command(0xE8, 0x80 if final else 0, number, TARGET_BLOCKS[number],
                       f"LOAD block #{number} final={int(final)}", expected)


def install_target(scp, expected=(0x9000, 0x6310)):
    return vpcd.install_applet(scp, TARGET_PACKAGE, TARGET_INSTANCE, TARGET_INSTANCE, expected)


def delete_target(scp, related, expected=(0x9000,)):
    return vpcd.delete_object(scp, TARGET_PACKAGE if related else TARGET_INSTANCE,
                              related, "DELETE package related" if related else "DELETE instance", expected)


def registry(memory):
    path = Path(str(memory) + ".cap-registry")
    data = path.read_bytes()
    require(data[:5] == b"VCR1\x02" and zlib.crc32(data[:-4]) & 0xffffffff == int.from_bytes(data[-4:], "big"), "bad VCR2 CRC")
    count = data[9]
    offset = 10
    packages = []
    instances = []

    def lv_at():
        nonlocal offset
        length = data[offset]
        value = data[offset + 1:offset + 1 + length]
        offset += 1 + length
        return value

    for _ in range(count):
        package_id = data[offset]
        offset += 1
        package_aid = lv_at()
        length = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4 + length
        packages.append(package_aid)
        instance_count = data[offset]
        offset += 1
        for _ in range(instance_count):
            lv_at()
            instance_aid = lv_at()
            offset += 3
            instances.append((package_id, instance_aid))
    require(offset == len(data) - 4, "VCR2 trailing bytes")
    require(len(set(packages)) == len(packages), "duplicate package AID in VCR2")
    require(len(set(instances)) == len(instances), "duplicate instance AID in VCR2")
    return packages, instances


class Card:
    def __init__(self, name):
        self.name = name
        self.dir = WORK / name
        self.dir.mkdir(exist_ok=True)
        self.memory = self.dir / "card.bin"
        self.memory.write_bytes(b"")
        Path(str(self.memory) + ".cap-registry").unlink(missing_ok=True)
        self.process = None
        self.connection = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.generation = 0
        self.restart_snapshot = None
        self.start()

    def start(self, resume=False):
        host, port = self.listener.getsockname()
        command = [str(ROOT / "tools/env"), str(WORK / "choupi"), "-m", str(self.memory), "-s",
                   "--vpcd", f"{host}:{port}", "--applet-aid", BASE_INSTANCE.hex(), "--rom-mask", str(WORK / "flash")]
        if resume:
            command.append("--resume")
        else:
            command += ["--package-id", "63", "--cap-code", str(WORK / "empty-card-dummy.bin")]
        log = LOGS / f"review-20261207b-gpstate-{self.name}-emulator-{self.generation}.log"
        with log.open("wb") as output:
            self.process = subprocess.Popen(command, cwd=WORK, stdout=output, stderr=output, start_new_session=True)
        self.connection, _ = vpcd.accept_vpcd(self.listener, self.process, 20, log, self.name)
        self.connection.settimeout(30)
        vpcd.send_message(self.connection, b"\x01")
        vpcd.send_message(self.connection, b"\x04")
        atr = vpcd.receive_message(self.connection)
        require(atr == bytes.fromhex("3B800181"), f"ATR {atr.hex()}")
        select(self.connection, label="SELECT ISD at start")
        self.generation += 1

    def auth(self, key=DEFAULT_KEY):
        scp = Auth(self.connection, key)
        scp.authenticate()
        return scp

    def restart(self):
        self.connection.close()
        self.connection = None
        self.process.wait(timeout=30)
        require(self.process.returncode == 0, f"clean disconnect exit={self.process.returncode}")
        self.restart_snapshot = registry(self.memory)
        self.start(resume=True)

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.process is not None and self.process.poll() is None:
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
        self.listener.close()


def setup(card):
    scp = card.auth()
    vpcd.load_package(scp, BASE_CODE, BASE_PACKAGE)
    vpcd.install_applet(scp, BASE_PACKAGE, BASE_INSTANCE, BASE_INSTANCE)
    return scp


def registry_status(scp):
    packages = vpcd.get_status(scp, 0x20)
    applets = vpcd.get_status(scp, 0x40)
    modules = vpcd.get_status(scp, 0x10)
    for aid in (BASE_PACKAGE, TARGET_PACKAGE):
        require(packages.count(aid) <= 1, f"duplicate package status {aid.hex()}")
    for aid in (BASE_INSTANCE, TARGET_INSTANCE):
        require(applets.count(aid) <= 1, f"duplicate instance status {aid.hex()}")
    require(packages.count(BASE_PACKAGE) == 1 and applets.count(BASE_INSTANCE) == 1,
            "unrelated baseline absent")
    require(BASE_PACKAGE in modules and BASE_INSTANCE in modules, "baseline module registry mismatch")
    return packages, applets, modules


def check_target(scp, expected):
    packages, applets, _ = registry_status(scp)
    loaded = TARGET_PACKAGE in packages
    installed = TARGET_INSTANCE in applets
    if expected == "absent":
        require(not loaded and not installed, f"target partially published loaded={loaded} installed={installed}")
    elif expected == "loaded":
        require(loaded and not installed, f"target expected loaded-only loaded={loaded} installed={installed}")
    elif expected == "installed":
        require(loaded and installed, "target not fully installed")
    elif expected == "instance-delete-boundary":
        require(loaded, "instance DELETE lost package")
    elif expected == "related-delete-boundary":
        require(loaded == installed, f"delete_related partial loaded={loaded} installed={installed}")
    else:
        raise ValueError(expected)
    log_event("registry", expected=expected, target_loaded=loaded, target_installed=installed,
              packages=vpcd.get_status(scp, 0x20).hex().upper(), applets=vpcd.get_status(scp, 0x40).hex().upper())


def independent_cycle(scp):
    packages, applets, _ = registry_status(scp)
    if TARGET_INSTANCE in applets:
        delete_target(scp, False)
    if TARGET_PACKAGE in vpcd.get_status(scp, 0x20):
        delete_target(scp, True)
    vpcd.load_package(scp, TARGET_CODE, TARGET_PACKAGE)
    install_target(scp, (0x9000,))
    check_target(scp, "installed")
    delete_target(scp, False)
    delete_target(scp, True)
    check_target(scp, "absent")
    log_event("independent_cycle", result="PASS")


def post(card, expected="absent", key=DEFAULT_KEY, independent=True):
    select(card.connection, label="SELECT ISD for next-valid service")
    scp = card.auth(key)
    check_target(scp, expected)
    if card.restart_snapshot is not None:
        packages_disk, instances_disk = card.restart_snapshot
        loaded = TARGET_PACKAGE in packages_disk
        installed = any(aid == TARGET_INSTANCE for _, aid in instances_disk)
        require(packages_disk.count(BASE_PACKAGE) == 1 and
                any(aid == BASE_INSTANCE for _, aid in instances_disk),
                "restart disk baseline missing")
        if expected == "absent":
            require(not loaded and not installed, "restart disk has partial LOAD")
        elif expected == "loaded":
            require(loaded and not installed, "restart disk is not loaded-only")
        elif expected == "instance-delete-boundary":
            require(loaded, "restart disk lost package during instance DELETE")
        elif expected == "related-delete-boundary":
            require(loaded == installed, "restart disk has partial delete_related")
        log_event("restart_disk_registry", result="PASS", target_loaded=loaded,
                  target_installed=installed)
        card.restart_snapshot = None
    select(card.connection, BASE_INSTANCE, "SELECT unrelated baseline after operation")
    select(card.connection, label="reSELECT ISD after baseline")
    scp = card.auth(key)
    registry_status(scp)
    if expected == "loaded":
        install_target(scp, (0x9000,))
        check_target(scp, "installed")
    if independent:
        independent_cycle(scp)
    log_event("post", result="PASS", expected=expected)


def no_wait_delete(scp, related):
    data = bytes((0x4F, len(TARGET_PACKAGE if related else TARGET_INSTANCE))) + (TARGET_PACKAGE if related else TARGET_INSTANCE)
    lc = len(data) + 8
    header = bytes((0x84, 0xE4, 0, 0x80 if related else 0, lc))
    mac = vpcd.aes_cmac(scp.session_mac, scp.chaining_value + header + data)
    command = header + data + mac[:8] + b"\x00"
    STATE["seq"] += 1
    with APDU_LOG.open("a") as out:
        out.write(f"APDU {STATE['seq']:06d} case={STATE['case']} label=DELETE disconnect-before-response C={command.hex().upper()} R=NOT_READ\n")
    log_event("apdu_no_response", seq=STATE["seq"], command=command.hex().upper())
    vpcd.send_message(scp.connection, command)


def run_case(card, scp):
    name = card.name
    if name == "001-control-valid-cycle":
        return "absent"
    if name == "002-load-replay-nonfinal":
        start_load(scp)
        block(scp, 0)
        block(scp, 0, expected=(0x6A80,))
        return "absent"
    if name == "003-load-reorder":
        start_load(scp)
        block(scp, 1, expected=(0x6A80,))
        return "absent"
    if name == "004-load-omission":
        start_load(scp)
        block(scp, 0)
        block(scp, 2, expected=(0x6A80,))
        return "absent"
    if name == "005-load-repeat-final":
        vpcd.load_package(scp, TARGET_CODE, TARGET_PACKAGE)
        scp.command(0xE8, 0x80, len(TARGET_BLOCKS) - 1, TARGET_BLOCKS[-1], "repeat final LOAD block", (0x6A80,))
        return "loaded"
    if name == "006-load-premature-final":
        start_load(scp)
        for index in range(len(TARGET_BLOCKS) - 1):
            block(scp, index, final=index == len(TARGET_BLOCKS) - 2,
                  expected=(0x9000, 0x6310) if index < len(TARGET_BLOCKS) - 2 else (0x6A80,))
        return "absent"
    if name == "007-install-before-load":
        install_target(scp, (0x6A82,))
        return "absent"
    if name == "008-install-during-partial-load":
        start_load(scp)
        block(scp, 0)
        install_target(scp, (0x6A82,))
        return "absent"
    if name == "009-load-block-without-init":
        block(scp, 0, expected=(0x6A80,))
        return "absent"
    if name == "010-short-lc-understated":
        bad_short_lc(scp, -1, "short protected GET STATUS understated Lc", b"\x67\x00")
        return "absent"
    if name == "011-short-lc-overstated":
        bad_short_lc(scp, 1, "short protected GET STATUS overstated Lc")
        return "absent"
    if name in ("012-extended-lc-zero", "013-extended-lc-inconsistent"):
        extended_secure_frame(scp, name.startswith("013"))
        return "absent"
    if name == "014-select-repeat-interleave":
        start_load(scp)
        block(scp, 0)
        select(card.connection, label="repeat SELECT ISD #1")
        select(card.connection, BASE_INSTANCE, "interleaved SELECT baseline during LOAD")
        select(card.connection, BASE_INSTANCE, "repeat SELECT same baseline")
        select(card.connection, label="reSELECT ISD after interleave")
        return "absent"
    if name == "015-reset-partial-load":
        start_load(scp)
        block(scp, 0)
        for reset_number in (1, 2):
            vpcd.send_message(card.connection, b"\x02")
            vpcd.send_message(card.connection, b"\x04")
            require(vpcd.receive_message(card.connection) == bytes.fromhex("3B800181"),
                    f"reset {reset_number} ATR")
        select(card.connection, label="SELECT ISD after repeated reset")
        scp.command(0xF2, 0x20, 2, bytes.fromhex("4F00"), "stale SCP03 after reset", (0x6982,))
        return "absent"
    if name in ("016-disconnect-partial-load", "017-disconnect-before-install"):
        start_load(scp)
        if name.startswith("016"):
            block(scp, 0)
            card.restart()
            card.restart()
        else:
            vpcd.load_package(scp, TARGET_CODE, TARGET_PACKAGE)
            card.restart()
        return "absent" if name.startswith("016") else "loaded"
    if name in ("018-delete-instance-disconnect", "019-delete-related-disconnect"):
        vpcd.load_package(scp, TARGET_CODE, TARGET_PACKAGE)
        install_target(scp, (0x9000,))
        related = name.startswith("019")
        no_wait_delete(scp, related)
        card.restart()
        return "related-delete-boundary" if related else "instance-delete-boundary"
    if name == "020-scp03-command-replay":
        _, command = command_with_mac(scp, 0xF2, 0x80, 2, bytes.fromhex("4F00"), "protected GET STATUS original")
        response = vpcd.exchange(card.connection, command, "byte-exact SCP03 command replay")
        require(response[-2:] == b"\x69\x82", f"SCP03 replay: {response.hex().upper()}")
        return "absent"
    if name == "021-scp03-auth-replay":
        response = vpcd.exchange(card.connection, scp.auth_command, "byte-exact EXTERNAL AUTHENTICATE replay")
        require(response[-2:] == b"\x69\x82", f"auth replay: {response.hex().upper()}")
        return "absent"
    if name == "022-put-key-replacement":
        vpcd.send_message(card.connection, b"\x02")
        vpcd.send_message(card.connection, b"\x04")
        vpcd.receive_message(card.connection)
        select(card.connection, label="SELECT ISD before PUT KEY")
        personalized = Auth(card.connection, DEFAULT_KEY)
        personalized.security_level = 3
        personalized.authenticate()
        plaintext = put_key_data(NEW_KEY, DEFAULT_KEY, 2)
        personalized.encrypted_command(0xD8, 0, 0x81, plaintext, "PUT KEY replace default")
        vpcd.send_message(card.connection, b"\x02")
        vpcd.send_message(card.connection, b"\x04")
        vpcd.receive_message(card.connection)
        select(card.connection, label="SELECT ISD with replaced keys")
        rejected = Auth(card.connection, DEFAULT_KEY)
        old = rejected.authenticate(expected=False)
        require(old[-2:] == b"\x69\x82", f"old key not rejected: {old.hex().upper()}")
        select(card.connection, label="SELECT ISD after old-key rejection")
        fresh = card.auth(NEW_KEY)
        registry_status(fresh)
        plaintext = put_key_data(DEFAULT_KEY, NEW_KEY, 2)
        restoring = Auth(card.connection, NEW_KEY)
        restoring.security_level = 3
        restoring.chaining_value = fresh.chaining_value
        # Reauthenticate at C-DECRYPTION rather than attempting to change the level mid-session.
        select(card.connection, label="SELECT ISD before key restore")
        restoring = Auth(card.connection, NEW_KEY)
        restoring.security_level = 3
        restoring.authenticate()
        restoring.encrypted_command(0xD8, 0, 0x81, plaintext, "PUT KEY restore default")
        vpcd.send_message(card.connection, b"\x02")
        vpcd.send_message(card.connection, b"\x04")
        vpcd.receive_message(card.connection)
        select(card.connection, label="SELECT ISD after key restore")
        rejected_new = Auth(card.connection, NEW_KEY).authenticate(expected=False)
        require(rejected_new[-2:] == b"\x69\x82", f"replaced key still works: {rejected_new.hex().upper()}")
        return "absent"
    raise ValueError(name)


def put_key_data(new_key, current_dek, version):
    result = bytearray((version,))
    for _ in range(3):
        encrypted = aes_ecb(current_dek, new_key)
        kcv = aes_ecb(new_key, bytes((1,)) * 16)[:3]
        result += b"\x88\x11\x10" + encrypted + b"\x03" + kcv
    require(len(result) == 70, "PUT KEY data length")
    return bytes(result)


CASES = [
    "001-control-valid-cycle", "002-load-replay-nonfinal", "003-load-reorder",
    "004-load-omission", "005-load-repeat-final", "006-load-premature-final",
    "007-install-before-load", "008-install-during-partial-load", "009-load-block-without-init",
    "010-short-lc-understated", "011-short-lc-overstated", "012-extended-lc-zero",
    "013-extended-lc-inconsistent", "014-select-repeat-interleave", "015-reset-partial-load",
    "016-disconnect-partial-load", "017-disconnect-before-install", "018-delete-instance-disconnect",
    "019-delete-related-disconnect", "020-scp03-command-replay", "021-scp03-auth-replay",
    "022-put-key-replacement",
]


def main():
    only = set(sys.argv[1:])
    selected = [name for name in CASES if not only or name in only]
    print(f"B7:CONFIG target_blocks={len(TARGET_BLOCKS)} target_bytes={len(TARGET_CODE)} baseline_bytes={len(BASE_CODE)} cases={len(selected)} timeouts=connect20s,apdu30s,disconnect30s", flush=True)
    failures = 0
    global CARD
    for name in selected:
        STATE["case"] = name
        started = time.monotonic()
        CARD = Card(name)
        try:
            scp = setup(CARD)
            expected = run_case(CARD, scp)
            post(CARD, expected)
            result = "PASS"
            error = ""
        except Exception as exc:
            result = "FAIL"
            error = f"{type(exc).__name__}: {exc}"
            failures += 1
        finally:
            CARD.close()
        if result == "PASS":
            try:
                packages_disk, instances_disk = registry(CARD.memory)
                require(packages_disk.count(BASE_PACKAGE) == 1 and TARGET_PACKAGE not in packages_disk,
                        "final disk package registry inconsistent")
                require(any(aid == BASE_INSTANCE for _, aid in instances_disk) and
                        all(aid != TARGET_INSTANCE for _, aid in instances_disk),
                        "final disk instance registry inconsistent")
                log_event("final_disk_registry", result="PASS")
            except Exception as exc:
                result = "FAIL"
                error += f" final-disk:{type(exc).__name__}: {exc}"
                failures += 1
        seconds = time.monotonic() - started
        log_event("case_result", result=result, expected=expected if 'expected' in locals() else None,
                  seconds=round(seconds, 3), error=error)
        print(f"B7:{result} case={name} expected={expected if 'expected' in locals() else None} seconds={seconds:.3f} error={error}", flush=True)
        if 'expected' in locals():
            del expected
    print(f"B7:SUMMARY pass={len(selected) - failures} fail={failures}", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
