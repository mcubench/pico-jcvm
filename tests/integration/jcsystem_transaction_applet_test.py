#!/usr/bin/env python3
"""Exercise JCSystem transactions and Java exception reasons through VPCD."""

from __future__ import annotations

import argparse
import hashlib
import os
import signal
import socket
import subprocess
import time
from pathlib import Path


AID = bytes.fromhex("A000000062030101")


def receive_exact(connection: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise RuntimeError("VPCD peer closed the connection")
        data.extend(part)
    return bytes(data)


def receive_message(connection: socket.socket) -> bytes:
    size = int.from_bytes(receive_exact(connection, 2), "big")
    if size == 0:
        raise RuntimeError("VPCD peer sent an empty frame")
    return receive_exact(connection, size)


def send_message(connection: socket.socket, value: bytes) -> None:
    connection.sendall(len(value).to_bytes(2, "big") + value)


def exchange(connection: socket.socket, apdu: bytes, label: str,
             expected_status: bytes = b"\x90\x00") -> bytes:
    send_message(connection, apdu)
    response = receive_message(connection)
    if response[-2:] != expected_status:
        raise RuntimeError(f"{label}: SW={response[-2:].hex().upper()} data={response.hex().upper()}")
    print(f"TEST:APDU {label} response={response.hex().upper()}")
    return response[:-2]


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=300)
    parser.add_argument("--log", type=Path)
    parser.add_argument(
        "--case", type=int, action="append", choices=range(1, 215),
        help="run only this numbered APDU case; may be repeated",
    )
    parser.add_argument(
        "--exclude-case", type=int, action="append", default=[],
        choices=range(1, 215),
        help="skip this numbered APDU case (a known red regression); may be repeated",
    )
    parser.add_argument(
        "--inject-frame-alloc-depth", type=int,
        help=("RV-20261106-43: with a CHOUPI_ENABLE_TEST_HOOKS PC build, fail the "
              "first insertion of this frame depth as an allocation failure "
              "during case 125"),
    )
    parser.add_argument(
        "--inject-array-alloc", nargs="?", const=4660, type=int, metavar="SIZE",
        help=("REV6-B12: fail construction of an array of SIZE entries "
              "in a test-hooks build (4660 for case 184, 203 for case 199)"),
    )
    parser.add_argument(
        "--inject-ownerpin-restore-commit", action="store_true",
        help=("Daily review 2026-12-11 #1: with a CHOUPI_ENABLE_TEST_HOOKS PC build, "
              "fail case 187's retry-count restore at the durable commit"),
    )
    parser.add_argument(
        "--inject-array-copy", action="store_true",
        help=("Daily review 2026-12-11 #2: with a CHOUPI_ENABLE_TEST_HOOKS PC build, "
              "fail the copy of a 203-entry array during case 199"),
    )
    parser.add_argument(
        "--inject-array-handle", action="store_true",
        help=("DR-09-ALLOC: with a CHOUPI_ENABLE_TEST_HOOKS PC build, fail the "
              "handle insertion of the next 4660-entry array"),
    )
    parser.add_argument(
        "--inject-scratch-alloc", action="store_true",
        help=("REV6-B12: with a CHOUPI_ENABLE_TEST_HOOKS PC build, fail the first "
              "Util/ArrayLogic scratch allocation during cases 179-182"),
    )
    parser.add_argument(
        "--inject-ownerpin-session-alloc", action="store_true",
        help=("REV6-B13: fail the next OwnerPIN validated-state native-session "
              "allocation during case 187"),
    )
    parser.add_argument(
        "--inject-ownerpin-decrement-alloc", action="store_true",
        help=("DR-12-OWNERPIN-RAM: with a CHOUPI_ENABLE_TEST_HOOKS PC build, inject "
              "a synthetic bad_alloc at case 187's durable decrement boundary"),
    )
    parser.add_argument(
        "--inject-ownerpin-restore", action="store_true",
        help=("SP-PIN-RESTORE-FAILURE: fail the retry-count restore after a "
              "correct classic OwnerPIN.check during case 187"),
    )
    parser.add_argument(
        "--restore-existing", action="store_true",
        help="reuse saved emulator memory and restore the installed applet",
    )
    parser.add_argument(
        "--gc-pressure-rounds", type=int, default=0,
        help=("repeat transient/object allocation APDUs followed by checks of "
              "static and persistent reference identity"),
    )
    parser.add_argument(
        "--memory", type=Path,
        default=repo / "artifacts/results/jcsystem-transaction-probe/FLASH_MEMORY",
        help="emulator flash image to initialize or restore",
    )
    parser.add_argument(
        "--cap-code", type=Path,
        help="override the generated CAP component image used for applet install",
    )
    parser.add_argument(
        "--light-install", action="store_true",
        help="skip the probe's 32,767-byte array for tests that do not need capacity coverage",
    )
    parser.add_argument(
        "--install-params",
        help="hex bytes passed as the applet's proprietary install parameters",
    )
    parser.add_argument(
        "--package-id", type=int, choices=range(56, 64), default=56,
        help="dynamic package ID to use while restoring an installed applet",
    )
    parser.add_argument(
        "--class-index", type=int, default=0,
        help="applet class index to restore with --restore-existing",
    )
    parser.add_argument(
        "--expect-register-reason", type=int, choices=(0, 1, 4), default=0,
        help="expected explicit Applet.register(AID) failure reason reported by case 70",
    )
    args = parser.parse_args()
    if args.inject_array_alloc is not None:
        os.environ["CHOUPI_TEST_FAIL_ARRAY_ALLOC_SIZE"] = str(args.inject_array_alloc)
    if args.inject_array_handle:
        os.environ["CHOUPI_TEST_FAIL_ARRAY_HANDLE_SIZE"] = "4660"
    if args.inject_ownerpin_restore_commit:
        os.environ["CHOUPI_TEST_FAIL_OWNERPIN_RESTORE_COMMIT_ONCE"] = "1"
    if args.inject_array_copy:
        os.environ["CHOUPI_TEST_FAIL_ARRAY_COPY_SIZE"] = "203"
    if args.inject_scratch_alloc:
        os.environ["CHOUPI_TEST_FAIL_SCRATCH_ALLOC_ONCE"] = "1"
    if args.inject_ownerpin_session_alloc:
        os.environ["CHOUPI_TEST_FAIL_OWNERPIN_SESSION_ALLOC_ONCE"] = "1"
    if args.inject_ownerpin_restore:
        os.environ["CHOUPI_TEST_FAIL_OWNERPIN_RESTORE_ONCE"] = "1"
    if args.inject_ownerpin_decrement_alloc:
        os.environ["CHOUPI_TEST_FAIL_OWNERPIN_DECREMENT_ALLOC_ONCE"] = "1"
    if args.inject_frame_alloc_depth:
        os.environ["CHOUPI_TEST_FAIL_FRAME_INSERT_DEPTH"] = str(
            args.inject_frame_alloc_depth)
    if not 0 <= args.gc_pressure_rounds <= 1000:
        parser.error("--gc-pressure-rounds must be between 0 and 1000")
    if args.light_install and args.install_params is not None:
        parser.error("--light-install cannot be combined with --install-params")
    build = repo / "build/jcsystem-transaction-probe"
    pc_build = Path(os.environ.get("PICO_JCVM_PC_BUILD_DIR", "build/choupi-pc"))
    if not pc_build.is_absolute():
        pc_build = repo / pc_build
    emulator = pc_build / "choupi"
    memory = args.memory.resolve()
    cap_code = args.cap_code.resolve() if args.cap_code else build / "load-code.bin"
    rom_mask = pc_build / "flash"
    for path in (emulator, cap_code, rom_mask):
        if not path.is_file():
            raise SystemExit(f"required input is missing: {path}; run tools/build-jcsystem-transaction-probe")
    memory.parent.mkdir(parents=True, exist_ok=True)
    if args.restore_existing:
        if not memory.is_file() or memory.stat().st_size == 0:
            raise SystemExit(
                f"saved memory is missing or empty: {memory}; run an installing probe first"
            )
    else:
        memory.write_bytes(b"")
        Path(f"{memory}.cap-registry").unlink(missing_ok=True)
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log_path = args.log or (
        repo / f"artifacts/logs/jcsystem-transaction-apdu-vpcd-{timestamp}.log"
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(args.timeout)
        host, port = listener.getsockname()
        command = [
            str(emulator), "-m", str(memory), "-s", "--vpcd", f"{host}:{port}",
            "--applet-aid", AID.hex(), "--rom-mask", str(rom_mask),
        ]
        if args.restore_existing:
            command.extend((
                "--restore-applet", str(args.package_id), str(args.class_index), AID.hex(),
                AID.hex(), str(cap_code),
            ))
        else:
            command.extend((
                "--package-id", "63", "--cap-code", str(cap_code),
            ))
            command.append("--install")
            install_params = "7f" if args.light_install else args.install_params
            if install_params is not None:
                if len(install_params) % 2 or any(
                    char not in "0123456789abcdefABCDEF"
                    for char in install_params
                ):
                    raise SystemExit("--install-params must be even-length hex")
                command.extend(("--install-params", install_params))
        command.append("-s")
        started = time.monotonic()
        with log_path.open("w+b") as log:
            process = subprocess.Popen(
                command, cwd=repo, stdout=log, stderr=log,
            )
            connection = None
            try:
                deadline = time.monotonic() + args.timeout
                while connection is None:
                    if process.poll() is not None:
                        log.flush()
                        log.seek(0)
                        details = log.read().decode("utf-8", errors="replace")[-2000:]
                        raise RuntimeError(
                            f"emulator exited before VPCD connect with status {process.returncode}:\n{details}"
                        )
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("timed out waiting for emulator VPCD connect")
                    listener.settimeout(min(1.0, remaining))
                    try:
                        connection, _ = listener.accept()
                    except socket.timeout:
                        continue
                connection.settimeout(args.timeout)
                send_message(connection, b"\x01")
                send_message(connection, b"\x04")
                atr = receive_message(connection)
                if atr != bytes.fromhex("3B800181"):
                    raise RuntimeError(f"unexpected ATR {atr.hex().upper()}")
                print(f"TEST:PASS ATR response={atr.hex().upper()}")
                select = b"\x00\xA4\x04\x00" + bytes((len(AID),)) + AID + b"\x00"
                exchange(connection, select, "transaction probe SELECT")

                streaming_input = b"a" + bytes(5118) + b"b"
                cases = (
                    (1, bytes.fromhex("0100"), "begin/depth/commit lifecycle"),
                    (2, b"\x02", "commit without transaction reason"),
                    (3, b"\x02", "abort without transaction reason"),
                    (4, bytes.fromhex("0100"), "nested begin reason and cleanup"),
                    (5, b"\x11", "abort restores persistent applet field"),
                    (7, b"\x11", "aborted value survives next APDU"),
                    (6, b"\x33", "commit preserves persistent applet field"),
                    (7, b"\x33", "committed value survives next APDU"),
                    (
                        8,
                        bytes.fromhex(
                            "BA7816BF8F01CFEA414140DE5DAE2223"
                            "B00361A396177A9CB410FF61F20015AD"
                        ),
                        "SHA-256 known-answer for abc",
                    ),
                    (
                        9,
                        bytes.fromhex(
                            "BA7816BF8F01CFEA414140DE5DAE2223"
                            "B00361A396177A9CB410FF61F20015AD"
                        ),
                        "SHA-256 update then doFinal state retention",
                    ),
                    (
                        10,
                        None,
                        "JCSystem scalar/extended memory overloads and commit capacity",
                    ),
                    (11, b"\x03", "unsupported initialized digest algorithm (MD5) reports NO_SUCH_ALGORITHM"),
                    (12, b"\x32", "50 CryptoException throws reuse one instance and update reason"),
                    (
                        13,
                        bytes((3, 3, 2, 0, 1, 0, 0,
                               2, 2, 0, 2, 1, 3, 1, 3, 0)),
                        "OwnerPINx try limit and predecrement behavior",
                    ),
                    (14, b"\x01", "static reference identity after restore"),
                    (15, b"\x01", "persistent array child identity after restore"),
                    (16, b"\x01", "persistent object array-field alias identity and mutation"),
                    (17, b"\x01", "checkcast byte array restored from Object[]"),
                    (18, b"\x01", "mismatched array checkcast throws ClassCastException"),
                    (19, b"\x01", "null array access throws catchable NullPointerException"),
                    (20, b"\x01", "array access throws catchable ArrayIndexOutOfBoundsException"),
                    (21, b"\x01", "division by zero throws catchable ArithmeticException"),
                    (22, b"\x01", "negative array size throws catchable NegativeArraySizeException"),
                    (23, b"\x01", "reference array store throws catchable ArrayStoreException"),
                    (24, b"\x01", "JCSystem invalid memory type throws SystemException with reason"),
                    (25, b"\x01", "java.lang.Object root class can be instantiated"),
                    (26, b"", "APDU incoming state violation returns without sending on the invalid APDU state"),
                    (27, b"\x01", "caught APDUException preserves the ILLEGAL_USE reason"),
                    (28, b"\x01", "transient byte/object arrays preserve clear events and values"),
                    (29, b"\x01", "invalid transient array event throws SystemException.ILLEGAL_VALUE"),
                    (30, b"\x01", "prepare transient values for deselect lifecycle check"),
                    (79, b"\x03", "empty transaction abort preserves live transient instance fields"),
                    (31, b"\x03", "CLEAR_ON_DESELECT clears while CLEAR_ON_RESET survives applet reselection"),
                    (32, b"\x01", "prepare transient values for card reset check"),
                    (33, b"\x03", "card reset clears both CLEAR_ON_DESELECT and CLEAR_ON_RESET arrays"),
                    (34, b"\x01", "unsupported object deletion throws SystemException.ILLEGAL_USE"),
                    (35, b"\x01", "isAppletActive recognizes the current applet and rejects an unknown AID"),
                    (36, b"\x01", "global byte array access and CLEAR_ON_RESET classification"),
                    (93, b"\x01", "global array batch preserves a live array and does not alias new arrays"),
                    (37, b"\x03", "global array invalid type and negative size exceptions"),
                    (38, b"\x01", "global array references cannot be stored in instance fields"),
                    (39, b"\x01", "global array references cannot be stored in static fields"),
                    (40, b"\x01", "global array references cannot be stored in array components"),
                    (41, b"\x00", "global Object[] retains and returns a same-package object"),
                    (42, b"\x01", "ordinary byte arrays are not integrity-sensitive"),
                    (43, b"\x03", "assertIntegrity rejects unsupported arrays and null"),
                    (44, b"\x0f", "integrity-sensitive array creation validation and unsupported reason"),
                    (45, b"\x03", "clearArray rejects non-sensitive arrays and null"),
                    (46, b"\x01", "integrity-sensitive array support is reported as false"),
                    (47, b"\x03", "integrity-sensitive query handles instances and null"),
                    (48, b"\x03", "shareable lookup returns null for absent servers and the default applet method"),
                    (49, b"\x01", "transient allocation batch 1 is reclaimed after APDU"),
                    (50, b"\x01", "transient allocation batch 2 reuses reclaimed slots"),
                    (51, b"\x01", "transient allocation batch 3 keeps heap size bounded"),
                    (52, b"\x01", "unreferenced object batch 1 is reclaimed after APDU"),
                    (53, b"\x01", "unreferenced object batch 2 reuses instance slots"),
                    (54, b"\x01", "unreferenced object batch 3 keeps instance heap bounded"),
                    (55, b"", "reselect invokes applet deselect and select callbacks exactly once"),
                    (94, b"\x01", "CLEAR_ON_DESELECT byte-array allocation is allowed during the select callback"),
                    (95, b"\x01", "rollback restores missing array bodies and reserves array identities"),
                    (96, b"\x01", "persistent array identities remain unique after emulator restart"),
                    (97, b"\x01", "persistent array slots above 255 do not alias low slots"),
                    (98, b"\x01", "high-index persistent array slots survive emulator restart"),
                    (56, b"\x01", "rejected applet selection clears selection until a later successful select"),
                    (57, b"", "power-off/on and reader reset skip applet deselect callbacks"),
                    (58, b"\x33", "committed persistent applet field survives emulator process restart"),
                    (59, b"\x01", "APDU.getCurrentAPDU returns the active process APDU object"),
                    (60, b"\x01", "APDU.getCurrentAPDU is unavailable during applet select callback"),
                    (61, b"\x01", "APDU.getCurrentAPDUBuffer returns the active process buffer"),
                    (62, b"\x01", "APDU.getCurrentAPDUBuffer is unavailable during applet select callback"),
                    (63, b"\x01", "APDU.waitExtension rejects no-chaining mode"),
                    (64, b"\x01", "APDU.waitExtension is accepted for normal outgoing mode"),
                    (65, b"\x01", "JCSystem.lookupAID returns only a matching installed AID"),
                    (66, b"\x0f", "JCSystem.lookupAID validates null and byte-array bounds"),
                    (67, b"\x04", "Applet.register() is rejected outside installation"),
                    (68, b"\x04", "Applet.register(AID) is rejected outside installation"),
                    (69, b"\x01", "Applet.register(AID) rejects an invalid AID length"),
                    (70, bytes((args.expect_register_reason,)), "Applet.register(AID) reports the expected install-time validation reason"),
                    (71, b"\x0b", "Applet.selectingApplet is true during select and process, false during deselect"),
                    (73, b"\x0b", "Applet.selectingApplet is false during deselect and resumes for the next selection"),
                    (75, b"\x01", "AID byte-array equality returns false for null and compares valid full and partial AIDs"),
                    (76, b"\x01", "JCSystem.getAID is null before register and isAppletActive is true after register during install"),
                    (77, b"\x0f", "JCSystem.isAppletActive is true during install/select/deselect/process callbacks"),
                    (78, b"\x01", "UserException.throwIt is caught and preserves its reason"),
                    (80, b"\x01", "clear one static alias so GC can reclaim its persistent array"),
                    (81, b"\x01", "unread static alias restores the reclaimed persistent array from flash"),
                    (82, b"\x01", "nested persistent array aliases and leaf identity survive restore"),
                    (83, bytes((3, 0)), "persistent write capacity overflow is catchable and does not mutate the array"),
                    (85, b"", "normal process return auto-aborts applet transaction"),
                    (86, b"", "uncaught exception auto-aborts applet transaction"),
                    (87, b"\x01", "arm transaction during deselect lifecycle callback"),
                    (88, b"\x01", "arm transaction during rejected select callback"),
                    (89, b"\x01\x5a", "non-atomic arrayCopy exceeds commit capacity and survives abort"),
                    (90, b"\x43\x12", "non-atomic same-array write survives abort after atomic write"),
                    (91, b"\x11\x54", "non-atomic write to a different array survives while atomic array rolls back"),
                    (92, b"\x63\x12", "atomic write after non-atomic write rolls back to non-atomic baseline"),
                    (102, bytes((2, 3, 1, 3, 1, 1, 3)), "OwnerPIN try counter and validated flag stay out of transactions"),
                    (103, bytes((0, 3)), "card reset clears OwnerPIN validation and keeps the try counter"),
                    (104, bytes((2, 2, 0, 2, 2, 3)), "persistent OwnerPINx: presentation outside, administration inside transactions"),
                    (105, bytes((0, 2)), "record one failed OwnerPIN try"),
                    (106, bytes((0, 2)), "OwnerPIN try counter survives restore; validation cleared"),
                    (112, bytes((13, 1, 1, 1)), "Cipher.OneShot matches Cipher.getInstance and reports its algorithm"),
                    (113, bytes((5, 5, 32, 0xBA, 3)), "MessageDigest.OneShot: ILLEGAL_USE after close and on update, SHA-256, NO_SUCH_ALGORITHM"),
                    (114, bytes((1, 1, 1, 12)), "a OneShot reference cannot be stored in a field, array or static"),
                    (115, bytes((1, 5)), "two Signature.OneShot instances, a third is NO_RESOURCE"),
                    (115, bytes((1, 5)), "OneShot instances were released when process() returned"),
                    (117, b"\x01", "arm OneShot use in select()"),
                    (118, b"\x02", "OneShot instances opened in select() are released before process()"),
                    (119, bytes.fromhex("18917c887594f95a0a81701c589533ff21c74b1fb567e4521272f37815a64275"), "InitializedMessageDigest SHA-256 continues from an intermediate state"),
                    (120, bytes.fromhex("050118917c88"), "InitializedMessageDigest.OneShot: update ILLEGAL_USE, bad length ILLEGAL_VALUE, digest"),
                    (121, b"\x01", "MessageDigest update reads 5 KiB from a persistent applet array"),
                    (122, hashlib.sha256(streaming_input * 7 + streaming_input[:63]).digest(), "MessageDigest streams 35,903 bytes, retaining state across APDUs and transaction abort"),
                    (123, hashlib.sha256(b"").digest(), "MessageDigest is reusable after doFinal"),
                    (
                        124,
                        b"".join(hashlib.new(name, streaming_input).digest()
                                 for name in ("sha1", "sha224", "sha256", "sha384", "sha512")),
                        "All five SHA digests accept 5 KiB in one doFinal",
                    ),
                    (125, b"\x3f", "method-entry frame limit and APDU recovery"),
                    (126, b"\x01", "ArrayLogic exact and superclass exception catches"),
                    (127, b"\x01", "non-atomic byte ArrayLogic writes survive abort"),
                    (128, b"\x01", "non-atomic short ArrayLogic writes survive abort"),
                    (129, b"\x01", "atomic ArrayLogic rejects over-capacity writes"),
                    (130, b"\x01", "non-atomic ArrayLogic updates an oversized record"),
                    (132, b"\x01", "non-atomic int ArrayLogic writes survive abort"),
                )
                if args.case and 131 in args.case:
                    cases += ((131, b"\xff\xff", "read back oversized ArrayLogic writes"),)
                if args.case and 204 in args.case:
                    cases += ((204, b"", "RV-17 object graph build, collect, walk and drop"),)
                if args.case and 206 in args.case:
                    cases += ((206, b"\x00\x01" if args.restore_existing else b"\x1f\x01",
                               "RV-05 failed persistent fields preserve the committed state"),)
                if args.case and 203 in args.case:
                    cases += ((203, b"", "RV-19 maximum-length persistent Util copy and fill"),)
                if args.restore_existing and args.case and 200 in args.case:
                    # Daily review 2026-12-11 #1, after --inject-ownerpin-restore-commit.
                    cases += ((200, b"\x02\x00",
                               "case 187's PIN stays charged after a failed restore commit and a restart"),)
                cases += (
                    (74, b"", "unknown AID SELECT preserves the current applet"),
                    (133, b"\x11", "abort restores an ordinary local array"),
                    (134, b"\x01", "abort clears a local reference allocated in the transaction"),
                    (135, b"\x03", "Util.arrayCompare rejects null and negative length"),
                    (136, b"\x01", "JCSystem.isTransient(null) returns NOT_A_TRANSIENT_OBJECT"),
                    (137, b"\x01", "APDU.receiveBytes before incoming state reports ILLEGAL_USE"),
                    (198, b"\x01\x01\x01", "RV-01 caller locals and root survive nested errors and a frame overflow"),
                    (199, b"\x01", "a transient HMAC key with 203-byte storage builds"),
                    (138, b"", "short APDU outgoing length above 256 reports BAD_LENGTH"),
                    (139, b"", "outgoing length above the no-chaining limit reports BAD_LENGTH"),
                    (140, b"\x42", "completed APDU output survives a warning status"),
                    (141, b"\x01\x02\x03\x04", "dense int switch uses 32-bit bounds"),
                    (142, b"\x01", "select() throwing ISOException is reported as 6999"),
                    (143, b"\x42", "GET RESPONSE with no VM pending data reaches the applet"),
                    (144, b"\x03\x00\x00\x07", "Util.setShort handles capacity failure, standalone writes and rollback"),
                    (207, b"\x1f", "Util fills preserve atomic and non-atomic rollback boundaries"),
                    (208, b"\x07", "A-5 an array promoted inside an aborted transaction keeps its before-image and can be republished"),
                    (209, b"\x00\x01\x01\x00\x05\x03\x03",
                     "INV-03 OwnerPIN check, isValidated and reset use subclass validated-flag overrides"),
                    (210, bytes((1, 0x6A, 0x81, 1, 3, 2, 1, 3, 3, 0x55, 0x66)),
                     "INV-03 throwIt reuses one runtime-owned instance and keeps the latest reason"),
                    (211, b"\x3f",
                     "INV-03 Util.arrayCopy overlap, atomic rollback, non-atomic persistence and bounds"),
                    (212, b"\x1f",
                     "INV-03 Applet.install refuses with SW_FUNC_NOT_SUPPORTED via the shared ISOException"),
                    (213, b"\x3f\x00",
                     "INV-03 OneShot ILLEGAL_USE members, closed delegate and buildKeyWithSharedDomain"),
                    (214, b"\xff\xff",
                     "INV-03 Dispatcher, BasicService and RMIService natives with overrides and returned exceptions"),
                    (145, b"\x00", "ECDSA accepts an initialized transient EC private key"),
                    (146, bytes.fromhex("0105020304050606010203040506"),
                     "HMAC length replacement reuses storage and rolls back key bytes"),
                    (154, b"\x01", "GCM no-IV init equals a zero IV and doFinal resets"),
                    (155, b"\x43", "00 CB reaches the selected applet"),
                    (159, b"\x43", "case-3 command without Le returns response data"),
                    (150, b"\x01", "Cipher stops using a CLEAR_ON_DESELECT key after deselect"),
                    (152, b"\x01", "Cipher re-initialized with a CLEAR_ON_RESET key survives deselect"),
                    (160, b"\x01", "Cipher doFinal after clearKey throws UNINITIALIZED_KEY"),
                    (161, b"\x01", "Cipher is unusable after a failed re-init"),
                    (162, b"\x01", "Cipher refuses to run after an aborted re-init with a cleared key"),
                    (163, b"\x01", "clearKey then setKey does not revive the init key bytes"),
                    (167, b"\x00", "Cipher refuses after clearKey or setKey for DES, transient AES update, GCM, RSA-CRT"),
                    (168, b"\x01", "Cipher refuses a key created in an aborted transaction"),
                    (169, b"\x00", "Signature and KeyAgreement refuse a cleared key with UNINITIALIZED_KEY"),
                    (170, b"\x00", "transient DES, HMAC and EC deselect keys and their engines are cleared after deselect"),
                    (172, b"\x00", "DES-CBC, AES-CTR, AES-GCM and OneShot refuse after clearKey with a positive run first"),
                    (173, b"\x00", "init with a built but unset key throws UNINITIALIZED_KEY for Cipher, Signature and KeyAgreement"),
                    (175, b"\x01", "ISOException.throwIt instance cannot be stored"),
                    (178, b"\x07", "EC, HMAC and RSA-CRT TRANSIENT_DESELECT keys work in the selected context"),
                    (177, b"\x07", "applet-own exception stays storable; APDU object refused in static and array"),
                    (176, b"\x03", "ServiceException and UtilException throwIt instances cannot be stored"),
                    (174, b"\x07", "JCRE-owned CryptoException cannot be stored in a field, static or array"),
                    (166, b"\x01", "RSA Cipher refuses to run after clearKey and new components"),
                    (147, b"\x0f", "APDU buffer and APDU object stores are refused"),
                    (148, b"\x01", "storing the install argument array is refused"),
                    (164, b"\x01", "Cipher holding the only key reference requests object deletion"),
                    (165, b"\x01", "Cipher key survives object deletion when only the Cipher holds it"),
                    (157, b"", "uncaught VM-raised exceptions return 6F00 and the card stays usable"),
                    (179, b"\x01", "persistent Util.arrayCopyNonAtomic uses a scratch buffer"),
                    (180, b"\x01", "persistent Util.arrayFillNonAtomic uses a scratch buffer"),
                    (181, b"\x01", "persistent ArrayLogic repack copy uses a scratch buffer"),
                    (182, b"\x01", "persistent ArrayLogic fill uses a scratch buffer"),
                    (184, b"\x01", "a 4660-entry array allocation"),
                    (191, b"\x01", "a global byte-array allocation"),
                    (192, b"\x01", "a global reference-array allocation"),
                    (193, b"\x01", "a direct reference-array allocation"),
                    (194, b"\x01", "a transient byte-array allocation"),
                    (195, b"\x01", "persistent ArrayLogic atomic repack copy uses a scratch buffer"),
                    (196, b"\x01", "persistent ArrayLogic non-atomic fill uses a scratch buffer"),
                    (197, b"\x00\x05\x01\x00\x08\x00", "install-time nested transaction: depth 0, own level, abort undoes only it"),
                    (185, b"\x09\x01", "nine persistent OwnerPINs stay validated across commit and abort"),
                    (186, bytes((1, 3, 1, 3, 1, 2, 0, 0, 0, 0, 0, 3, 0, 3, 0)),
                     "OwnerPIN success, failed charging, blocking and reset survive commit and abort"),
                    (187, b"\x00\x01\x03\x01", "OwnerPIN validated-state allocation positive control"),
                    (205, b"\x00\x01\x03\x01\x01",
                     "persistent new PIN checks durably and abort rolls back its creation"),
                    (188, b"\x01" if os.environ.get("PICO_JCVM_TEST_OBJECT_DELETION") == "1" else b"\xe6",
                     "deleting one PIN preserves another PIN's validation (E6 when deletion is unavailable)"),
                    (189, b"\x00\x01", "a replacement PIN starts unvalidated"),
                    (190, b"\x00\x00" if args.restore_existing else b"\x00\x01",
                     "serialized replacement PIN cannot inherit validation"),
                    # Review 2026-11-27 #8, fixed; moved out of the red list.
                    (149, b"\x01\x01", "INSTALL lets the applet begin and commit its own transaction"),
                    # Review 2026-11-27 #21 and #27, fixed.
                    (156, b"", "uncaught applet ISOException subclass keeps its status word"),
                    (201, b"", "CAPIN-09 itableswitch across +32768 selects cases and default"),
                    (202, b"", "CAPIN-09 itableswitch across -32768 selects cases and default"),
                    (158, b"\x00", "athrow of a non-Throwable object raises SecurityException"),
                )
                selected_cases = (
                    [case for case in cases if case[0] in args.case]
                    if args.case
                    else cases
                )
                selected_cases = [
                    case for case in selected_cases
                    if case[0] not in args.exclude_case
                ]
                for p1, expected, label in selected_cases:
                    if p1 == 206 and args.restore_existing:
                        restored = exchange(connection, bytes((0x80, 0, p1, 1, 0)), label)
                        if restored != expected:
                            raise RuntimeError(f"{label}: expected {expected.hex()}, got {restored.hex()}")
                        print(f"TEST:PASS {label}", flush=True)
                        continue
                    if p1 == 187 and (args.inject_ownerpin_session_alloc or
                                      args.inject_ownerpin_restore):
                        # Both faults: SystemException NO_RESOURCE, the attempt
                        # stays charged and the PIN is not validated.
                        injected = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                            "injected OwnerPIN failure")
                        after = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                         "OwnerPIN validation after allocation failure")
                        if injected != b"\xe5\x00\x02\x00" or after != expected:
                            raise RuntimeError(
                                f"{label}: injected={injected.hex()} after={after.hex()}")
                        print(f"TEST:PASS {label} fails closed, stays charged and recovers")
                        continue
                    if p1 in (184, 191, 192, 193, 194) and (
                            args.inject_array_alloc or args.inject_array_handle):
                        injected = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                            "injected array allocation failure")
                        after = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                         "same allocation after the failure")
                        failure = b"\xe5" if p1 in (184, 193) else b"\xe2"
                        if injected != failure or after != expected:
                            raise RuntimeError(
                                f"{label}: injected={injected.hex()} after={after.hex()}")
                        print(f"TEST:PASS {label} fails with a controlled resource error and recovers", flush=True)
                        continue
                    if p1 in (179, 180, 181, 182, 195, 196) and args.inject_scratch_alloc:
                        # REV6-B12: the injected scratch failure surfaces as
                        # SystemException.NO_RESOURCE (E5), the destination is
                        # unchanged, and the same operation then succeeds.
                        injected = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                            "injected scratch allocation failure")
                        untouched = exchange(connection, bytes((0x80, 0, 183, 0, 0)),
                                             "destination unchanged after the failure")
                        after = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                         "same operation after the failure")
                        if injected != b"\xe5" or untouched != b"\x00" or after != expected:
                            raise RuntimeError(
                                f"{label}: injected={injected.hex()} "
                                f"destination={untouched.hex()} after={after.hex()}")
                        print(f"TEST:PASS {label} fails with NO_RESOURCE and recovers", flush=True)
                        continue
                    if p1 == 125 and args.inject_frame_alloc_depth:
                        # RV-20261106-43: the injected frame-insertion failure
                        # surfaces as StackOverflowException (6F00); the same
                        # session then recurses to 64 frames normally.
                        injected = exchange(connection, bytes((0x80, 0, p1, 62, 0)),
                                            "injected frame allocation failure",
                                            b"\x6f\x00")
                        after = exchange(connection, bytes((0x80, 0, p1, 62, 0)),
                                         "64 frames are usable after the failure")
                        limit = exchange(connection, bytes((0x80, 0, p1, 63, 0)),
                                         "65th frame is still rejected", b"\x6f\x00")
                        again = exchange(connection, bytes((0x80, 0, p1, 62, 0)),
                                         "64 frames are usable again")
                        if injected or after != expected or limit or again != expected:
                            raise RuntimeError(f"{label}: unexpected response data")
                        print("TEST:PASS RV-20261106-43 frame allocation failure "
                              "is contained and the session recovers")
                        continue
                    if p1 == 187 and args.inject_ownerpin_decrement_alloc:
                        # Synthetic bad_alloc checks exception translation only:
                        # no comparison, count 3 and unvalidated. The real
                        # snapshot reserve/assign allocator regression is in
                        # tools/test-persistent-transaction.
                        injected = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                            "OwnerPIN decrement allocation fails")
                        after = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                         "OwnerPIN validation after the failure")
                        if injected != b"\xe5\x00\x03\x00" or after != expected:
                            raise RuntimeError(
                                f"{label}: injected={injected.hex()} after={after.hex()}")
                        print(f"TEST:PASS {label}: synthetic durable bad_alloc is "
                              "NO_RESOURCE, uncharged and recovers", flush=True)
                        continue
                    if p1 == 187 and args.inject_ownerpin_restore_commit:
                        # The restore after a correct PIN fails at the durable
                        # commit: the attempt stays charged (2 of 3) in this
                        # session. The runner then restarts the emulator from
                        # this memory (--restore-existing --case 200) to check
                        # what the store publishes; no further 187 here, since
                        # update() would reset the count.
                        injected = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                            "OwnerPIN restore fails at the commit")
                        synced = exchange(connection, bytes((0x80, 0, 200, 0, 0)),
                                          "tries after the APDU-end sync")
                        if injected != b"\xe5\x00\x02\x00" or synced != b"\x02\x00":
                            raise RuntimeError(
                                f"{label}: injected={injected.hex()} synced={synced.hex()}")
                        print(f"TEST:PASS {label}: a failed restore commit stays charged "
                              "in the session", flush=True)
                        continue
                    if p1 == 199 and (args.inject_array_copy or args.inject_array_alloc == 203):
                        # The applet catches NO_RESOURCE and retries the same
                        # workspace allocation in the same session.
                        stage = "copy" if args.inject_array_copy else "construction"
                        injected = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                            f"injected transient storage {stage} failure")
                        after = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                         "the same key after the failure")
                        if injected != b"\xe5" or after != expected:
                            raise RuntimeError(f"{label}: injected={injected.hex()} after={after.hex()}")
                        print(f"TEST:PASS {label}: {stage} failure is contained and the retry succeeds",
                              flush=True)
                        continue
                    if p1 == 198:
                        # RV-20261106-01: an AIOOBE 4 frames down is caught by
                        # the caller and a middle frame's 6A88 reaches it, with
                        # the caller's locals and root intact; after an
                        # uncatchable 65-frame overflow the same session
                        # repeats the check.
                        before = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                          "caller state after nested errors")
                        overflow = exchange(connection, bytes((0x80, 0, 125, 63, 0)),
                                            "65th frame aborts the APDU", b"\x6f\x00")
                        after = exchange(connection, bytes((0x80, 0, p1, 0, 0)),
                                         "caller state after the overflow")
                        if before != expected or overflow or after != expected:
                            raise RuntimeError(f"{label}: before={before.hex()} after={after.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 125:
                        # process() consumes one frame. Depth 62 adds 63
                        # recursive frames, and depth 63 requires one more.
                        before = exchange(connection, bytes((0x80, 0, p1, 62, 0)),
                                          "64 frames are usable")
                        rejected = exchange(connection, bytes((0x80, 0, p1, 63, 0)),
                                            "65th frame is rejected", b"\x6f\x00")
                        after = exchange(connection, bytes((0x80, 0, p1, 62, 0)),
                                         "64 frames are usable after rejection")
                        if before != expected or rejected or after != expected:
                            raise RuntimeError(f"{label}: unexpected response data")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 in (85, 86):
                        value_before = exchange(
                            connection,
                            bytes((0x80, 0x00, 58, 0x00, 0x00)),
                            f"{label}: capture persistent value",
                        )
                        send_message(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                        )
                        response = receive_message(connection)
                        if response != b"\x6f\x00":
                            raise RuntimeError(
                                f"{label}: expected SW=6F00 after abort, got "
                                f"{response.hex().upper()}"
                            )
                        print(f"TEST:APDU {label} response={response.hex().upper()}")
                        value = exchange(
                            connection,
                            bytes((0x80, 0x00, 58, 0x00, 0x00)),
                            f"{label}: verify persistent rollback",
                        )
                        if value != value_before:
                            raise RuntimeError(
                                f"{label}: persistent value was not restored: "
                                f"{value.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 87:
                        data = exchange(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                            label,
                        )
                        if data != expected:
                            raise RuntimeError(f"{label}: malformed arm response")
                        value_before = exchange(
                            connection,
                            bytes((0x80, 0x00, 58, 0x00, 0x00)),
                            "capture value before deselect transaction",
                        )
                        exchange(
                            connection,
                            bytes.fromhex("00A4040008A00000015100000000"),
                            "deselect callback opens a transaction",
                        )
                        exchange(connection, select, "select after deselect rollback")
                        value = exchange(
                            connection,
                            bytes((0x80, 0x00, 58, 0x00, 0x00)),
                            "verify deselect transaction rollback",
                        )
                        if value != value_before:
                            raise RuntimeError(
                                "deselect transaction was not rolled back: "
                                f"{value.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 88:
                        data = exchange(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                            label,
                        )
                        if data != expected:
                            raise RuntimeError(f"{label}: malformed arm response")
                        value_before = exchange(
                            connection,
                            bytes((0x80, 0x00, 58, 0x00, 0x00)),
                            "capture value before rejected-select transaction",
                        )
                        send_message(connection, select)
                        rejected = receive_message(connection)
                        if rejected[-2:] != b"\x69\x99":
                            raise RuntimeError(
                                f"{label}: expected SW=6999, got "
                                f"{rejected.hex().upper()}"
                            )
                        exchange(connection, select, "fresh select after transactional rejection")
                        value = exchange(
                            connection,
                            bytes((0x80, 0x00, 58, 0x00, 0x00)),
                            "verify rejected select transaction rollback",
                        )
                        if value != value_before:
                            raise RuntimeError(
                                "rejected select transaction was not rolled back: "
                                f"{value.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 77:
                        exchange(
                            connection,
                            bytes.fromhex("00A4040008A00000015100000000"),
                            "deselect applet while checking active state",
                        )
                        exchange(connection, select, "select applet for active lifecycle check")
                        observed = exchange(
                            connection,
                            bytes((0x80, 0x00, 77, 0x00, 0x00)),
                            label,
                        )
                        if observed != expected:
                            raise RuntimeError(
                                f"{label}: expected {expected.hex().upper()}, got {observed.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 in (150, 152, 170):
                        exchange(connection, bytes((0x80, 0, p1, 0, 0)), label + " setup")
                        exchange(connection, select, "reselect before " + label)
                        data = exchange(connection, bytes((0x80, 0, p1 + 1, 0, 0)), label)
                        if data != expected:
                            raise RuntimeError(f"{label}: expected {expected.hex()}, got {data.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 159:
                        data = exchange(connection, bytes.fromhex("00CB3FFF0100"), label)
                        if data != expected:
                            raise RuntimeError(f"{label}: expected {expected.hex()}, got {data.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 155:
                        data = exchange(connection, bytes.fromhex("00CB3FFF00"), label)
                        if data != expected:
                            raise RuntimeError(f"{label}: expected {expected.hex()}, got {data.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 204:
                        # 2**RV17_LOG2 nodes (default 8; persistent array chains
                        # fail beyond about 14 levels) of each kind; every op
                        # answers N, and the walk sees all nodes.
                        units = int(os.environ.get("RV17_LOG2", "3"))
                        kinds = [int(k) for k in os.environ.get("RV17_KINDS", "0,1,2").split(",")]
                        for kind in kinds:
                            for op in range(4):
                                p2 = op | kind << 2 | units << 4
                                started = time.monotonic()
                                got = exchange(connection, bytes((0x80, 0, p1, p2, 0)),
                                               f"{label} kind={kind} op={op}")
                                print(f"TEST:TIMING {label} kind={kind} op={op} "
                                      f"ms={(time.monotonic() - started) * 1000:.0f}")
                                if got != (1 << units).to_bytes(2, "big"):
                                    raise RuntimeError(f"{label} kind={kind} op={op}: {got.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 203:
                        # 31 KB minus one byte: allocate, fill, atomic copy,
                        # non-atomic copy, release; each answers its op.
                        for op in range(5):
                            p2 = (31 << 3) | op if op == 0 else op
                            got = exchange(connection, bytes((0x80, 0, p1, p2, 0)),
                                           f"{label} op={op}")
                            if got != bytes((op,)):
                                raise RuntimeError(f"{label} op={op}: got {got.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 in (201, 202):
                        # P2 0..5 maps to the value below the table, the four
                        # cases, and the value above it.
                        for p2, want in enumerate((0x0F, 1, 2, 3, 4, 0x0F)):
                            got = exchange(connection, bytes((0x80, 0, p1, p2, 0)),
                                           f"{label} p2={p2}")
                            if got != bytes((want,)):
                                raise RuntimeError(f"{label} p2={p2}: expected {want:02x}, got {got.hex()}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 156:
                        # P2=1/2: subclasses with a short or reference field
                        # (daily review 2026-12-11 #3), each followed by a valid APDU.
                        for kind in range(3):
                            exchange(connection, bytes((0x80, 0, p1, kind, 0)),
                                     f"{label} kind={kind}", b"\x6a\x88")
                            if exchange(connection, bytes((0x80, 0, 40, 0, 0)),
                                        "next APDU after uncaught ISOException subclass") != b"\x01":
                                raise RuntimeError(f"{label}: card unusable after kind={kind}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 157:
                        for kind in range(5):
                            exchange(connection, bytes((0x80, 0, p1, kind, 0)),
                                     f"{label} kind={kind}", b"\x6f\x00")
                            if exchange(connection, bytes((0x80, 0, 40, 0, 0)),
                                        "next APDU after uncaught exception") != b"\x01":
                                raise RuntimeError(f"{label}: card unusable after kind={kind}")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 74:
                        unknown_select = bytes.fromhex("00A4040007F000000001234500")
                        read_callbacks = bytes((0x80, 0, 55, 0, 0))
                        before = exchange(connection, read_callbacks, "read lifecycle counts")
                        exchange(connection, unknown_select, label, b"\x6a\x82")
                        after = exchange(connection, read_callbacks, "read counts after SELECT miss")
                        if len(before) != 4 or after != before:
                            raise RuntimeError(f"{label}: callback counts changed")
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 71:
                        exchange(
                            connection,
                            bytes((0x80, 0x00, 72, 0x00, 0x00)),
                            "reset selectingApplet lifecycle flags",
                        )
                        exchange(
                            connection,
                            bytes.fromhex("00A4040008A00000015100000000"),
                            "select the ISD to trigger applet deselection",
                        )
                        exchange(connection, select, "select applet for selectingApplet check")
                        observed = exchange(
                            connection,
                            bytes((0x80, 0x00, 71, 0x00, 0x00)),
                            "read selectingApplet lifecycle flags",
                        )
                        if observed != expected:
                            raise RuntimeError(
                                f"{label}: expected {expected.hex().upper()}, got {observed.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 73:
                        exchange(
                            connection,
                            bytes((0x80, 0x00, 72, 0x00, 0x00)),
                            "reset selectingApplet lifecycle flags",
                        )
                        exchange(
                            connection,
                            bytes.fromhex("00A4040008A00000015100000000"),
                            "select the ISD to trigger applet deselection",
                        )
                        exchange(connection, select, "reselect applet after ISD")
                        observed = exchange(
                            connection,
                            bytes((0x80, 0x00, 71, 0x00, 0x00)),
                            "read selectingApplet lifecycle flags",
                        )
                        if observed != expected:
                            raise RuntimeError(
                                f"{label}: expected {expected.hex().upper()}, got {observed.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 57:
                        transient_setup = exchange(
                            connection,
                            bytes((0x80, 0x00, 30, 0x00, 0x00)),
                            "prepare both transient clear classes before power-off",
                        )
                        if transient_setup != b"\x01":
                            raise RuntimeError(
                                "could not initialize reset and deselect transient arrays"
                            )
                        before = exchange(
                            connection,
                            bytes((0x80, 0x00, 55, 0x00, 0x00)),
                            "read applet lifecycle callback counts before power-off",
                        )
                        if len(before) != 4:
                            raise RuntimeError(
                                f"callback state before power-off: expected 4 bytes, got {before.hex().upper()}"
                            )
                        send_message(connection, b"\x00")
                        send_message(connection, b"\x01")
                        send_message(connection, b"\x04")
                        atr = receive_message(connection)
                        if atr != bytes.fromhex("3B800181"):
                            raise RuntimeError(
                                f"ATR after power-off/on {atr.hex().upper()}"
                            )
                        exchange(connection, select, "select applet after power-on")
                        after_power_on = exchange(
                            connection,
                            bytes((0x80, 0x00, 55, 0x00, 0x00)),
                            "read callback counts after power-off/on",
                        )
                        if (
                            len(after_power_on) != 4
                            or after_power_on[0] != (before[0] + 1) & 0xff
                            or after_power_on[1] != before[1]
                            or after_power_on[2:] != b"\x00\x00"
                        ):
                            raise RuntimeError(
                                f"power-off/on invoked an applet lifecycle callback: "
                                f"before={before.hex().upper()} "
                                f"after={after_power_on.hex().upper()}"
                            )
                        after_power_on_transients = exchange(
                            connection,
                            bytes((0x80, 0x00, 33, 0x00, 0x00)),
                            "verify both transient clear classes after power-off/on",
                        )
                        if after_power_on_transients != b"\x03":
                            raise RuntimeError(
                                "power-off/on did not clear both transient classes: "
                                f"{after_power_on_transients.hex().upper()}"
                            )
                        transient_setup = exchange(
                            connection,
                            bytes((0x80, 0x00, 30, 0x00, 0x00)),
                            "prepare both transient clear classes before reader reset",
                        )
                        if transient_setup != b"\x01":
                            raise RuntimeError(
                                "could not reinitialize transient arrays before reset"
                            )
                        send_message(connection, b"\x02")
                        exchange(connection, select, "select applet after reader reset")
                        after_reset = exchange(
                            connection,
                            bytes((0x80, 0x00, 55, 0x00, 0x00)),
                            "read callback counts after reader reset",
                        )
                        if (
                            len(after_reset) != 4
                            or after_reset[0] != (after_power_on[0] + 1) & 0xff
                            or after_reset[1] != after_power_on[1]
                            or after_reset[2:] != b"\x00\x00"
                        ):
                            raise RuntimeError(
                                f"reader reset invoked applet deselect(): "
                                f"after-power-on={after_power_on.hex().upper()} "
                                f"after-reset={after_reset.hex().upper()}"
                            )
                        after_reset_transients = exchange(
                            connection,
                            bytes((0x80, 0x00, 33, 0x00, 0x00)),
                            "verify both transient clear classes after reader reset",
                        )
                        if after_reset_transients != b"\x03":
                            raise RuntimeError(
                                "reader reset did not clear both transient classes: "
                                f"{after_reset_transients.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 == 56:
                        exchange(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                            "arm applet to reject next selection",
                        )
                        send_message(connection, select)
                        rejected = receive_message(connection)
                        if rejected[-2:] != b"\x69\x99":
                            raise RuntimeError(
                                f"rejected SELECT: expected SW=6999, got {rejected.hex().upper()}"
                            )
                        print(f"TEST:APDU rejected SELECT response={rejected.hex().upper()}")
                        send_message(
                            connection,
                            bytes((0x80, 0x00, 55, 0x00, 0x00)),
                        )
                        not_selected = receive_message(connection)
                        if not_selected[-2:] != b"\x69\x99":
                            raise RuntimeError(
                                "APDU after rejected SELECT was dispatched: "
                                f"{not_selected.hex().upper()}"
                            )
                        print(f"TEST:APDU APDU after rejected SELECT response={not_selected.hex().upper()}")
                        exchange(connection, select, "select applet after rejected selection")
                        reselection_state = exchange(
                            connection,
                            bytes((0x80, 0x00, 55, 0x00, 0x00)),
                            "read selection state after rejected reselect",
                        )
                        if (
                            len(reselection_state) != 4
                            or reselection_state[2] != 0
                            or reselection_state[3] != 0
                        ):
                            raise RuntimeError(
                                "reselection flag persisted after a rejected select: "
                                f"{reselection_state.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    if p1 in (31, 118):
                        exchange(connection, select, "reselect applet for transient lifecycle check")
                    if p1 in (33, 103):
                        send_message(connection, b"\x02")
                        exchange(connection, select, "reselect applet after card reset")
                    if p1 == 55:
                        before = exchange(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                            "read applet lifecycle callback counts before reselect",
                        )
                        if len(before) != 4:
                            raise RuntimeError(
                                f"callback state before reselect: expected 4 bytes, got {before.hex().upper()}"
                            )
                        exchange(connection, select, "reselect applet for callback check")
                        after = exchange(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                            "read applet lifecycle callback counts after reselect",
                        )
                        expected_counts = bytes(((before[0] + 1) & 0xff,
                                                 (before[1] + 1) & 0xff))
                        if (
                            len(after) != 4
                            or after[:2] != expected_counts
                            or after[2] != 1
                            or after[3] != 1
                        ):
                            raise RuntimeError(
                                f"{label}: expected callback state {expected_counts.hex().upper()}0101, got {after.hex().upper()}"
                            )
                        print(f"TEST:PASS {label}")
                        continue
                    command = bytes((0x80, 0x00, p1, 0x00, 0x00))
                    status = b"\x90\x00"
                    if p1 in (138, 139):
                        status = b"\x62\x81"
                    elif p1 == 140:
                        status = b"\x62\x83"
                    elif p1 == 143:
                        command = bytes.fromhex("00C0000001")
                    data = exchange(connection, command, label, status)
                    if p1 == 142:
                        exchange(connection, select, "selection callback throws", b"\x69\x99")
                        exchange(connection, select, "successful selection after rejection")
                    if p1 == 10:
                        if len(data) != 24 or data[:22] != (
                            bytes(18) + bytes.fromhex("7FFF7FFF")
                        ):
                            raise RuntimeError(
                                f"{label}: malformed report {data.hex().upper()}"
                            )
                        active_unused = int.from_bytes(data[22:24], "big")
                        if active_unused >= 0x7FFF:
                            raise RuntimeError(
                                f"{label}: persistent write did not consume commit capacity: "
                                f"unused={active_unused}"
                            )
                        print(
                            f"TEST:PASS {label} active_unused={active_unused}"
                        )
                        continue
                    if data != expected:
                        raise RuntimeError(
                            f"{label}: expected {expected.hex().upper()}, got {data.hex().upper()}"
                        )
                    print(f"TEST:PASS {label}")
                for round_number in range(args.gc_pressure_rounds):
                    for p1, label in (
                        (49, "GC pressure transient-array batch"),
                        (93, "GC pressure global-array batch"),
                        (52, "GC pressure unreferenced-instance batch"),
                        (14, "GC pressure static root identity"),
                        (15, "GC pressure persistent array child identity"),
                        (16, "GC pressure persistent object-field alias"),
                        (17, "GC pressure restored array type"),
                        (82, "GC pressure nested persistent array graph"),
                    ):
                        observed = exchange(
                            connection,
                            bytes((0x80, 0x00, p1, 0x00, 0x00)),
                            f"{label} round {round_number + 1}",
                        )
                        if observed != b"\x01":
                            raise RuntimeError(
                                f"{label} round {round_number + 1}: "
                                f"expected 01, got {observed.hex().upper()}"
                            )
                    print(f"TEST:PASS GC pressure round={round_number + 1}")
                total_passes = len(selected_cases) + 2 + args.gc_pressure_rounds * 8
                print(f"TEST:SUMMARY pass={total_passes} fail=0 elapsed_s={time.monotonic() - started:.3f}")
            finally:
                if connection is not None:
                    connection.close()
                if process.poll() is None:
                    try:
                        # Let the VPCD EOF path return through starting_jcre()
                        # so --save writes flash before this emulator exits.
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.send_signal(signal.SIGTERM)
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2)
    if os.environ.get("PICO_JCVM_HEAP_GC") == "1" and args.gc_pressure_rounds:
        log_contents = log_path.read_text(errors="replace")
        reclaimed_batches = log_contents.count(
            "HEAP_TRACE_GLOBAL_ARRAY_GC reclaimed=257"
        )
        expected_batches = args.gc_pressure_rounds + sum(
            1 for p1, _, _ in selected_cases if p1 == 93
        )
        if reclaimed_batches < expected_batches:
            raise RuntimeError(
                "global array reclamation telemetry mismatch: "
                f"expected at least {expected_batches} batches of 257, "
                f"observed {reclaimed_batches}"
            )
        print(
            "TEST:GLOBAL_ARRAY_GC "
            f"batches={reclaimed_batches} arrays_per_batch=257 "
            f"reclaimed_total={reclaimed_batches * 257}"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"TEST:FAIL {error}")
        raise SystemExit(1)
