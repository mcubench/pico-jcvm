#!/usr/bin/env python3
"""CAPIN-12 C12-04, uninjected path: a library LOAD whose static array
initializers exhaust persistent storage after the CAP record is stored.

No test hook. Library packages (no Applet component) run their StaticField
array initializers inside LOAD (B3). Each generated library carries one large
byte-array initializer, so after a few LOADs the persistent store is full and
the next LOAD fails in `initializeCapStaticArrays`/`setPersistentRef`, after
`choupi_store_cap_package`. That refusal must take the same cleanup as the
injected one (`refuse_after_store`): the package is absent from GET STATUS,
the earlier libraries are intact, and once one library is deleted the
identical LOAD succeeds. The emulator log must show that the refusal came
after the store (no `VPCD:CAP_LOAD_REJECT` for that LOAD), or the test would
only exercise a pre-store rejection. Build the max_crypto PC VM first.
"""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402

TABLES_CAP = (ROOT / "build/load-only-static-fixture/tables-cap/lostatic/"
              "tables/javacard/tables.cap")
FOLDER = "lostatic/tables/javacard/"
BASE_AID = bytes.fromhex("A00000015100000A")
REFUSED = (0x6A80, 0x6985, 0x6581, 0x6F00, 0x6A84)
ARRAY_BYTES = 32000
MAX_LIBRARIES = 8  # INV-28 dynamic package slots


def big_library(index: int) -> tuple[bytes, bytes]:
    """Tables library with a distinct AID and an ARRAY_BYTES byte initializer."""
    with ZipFile(TABLES_CAP) as cap:
        parts = {name: cap.read(FOLDER + name + ".cap")
                 for name in vpcd.COMPONENTS if FOLDER + name + ".cap" in cap.namelist()}
    aid = BASE_AID[:-1] + bytes((0x20 + index,))
    header = bytearray(parts["Header"])
    position = header.find(BASE_AID)
    assert position > 0 and header.count(BASE_AID) == 1
    header[position:position + len(BASE_AID)] = aid
    parts["Header"] = bytes(header)

    static = parts["StaticField"]
    # tag, size, image_size, reference_count, array_init_count = 1,
    # then type 3 (byte), count, values, default/non-default counts.
    image_size, reference_count, array_count = struct.unpack(">HHH", static[3:9])
    assert array_count == 1 and static[9] == 3
    old_count, = struct.unpack(">H", static[10:12])
    trailer = static[12 + old_count:]
    assert len(trailer) == 4
    values = bytes((index + offset) & 0xFF for offset in range(ARRAY_BYTES))
    body = (struct.pack(">HHH", image_size, reference_count, 1) +
            bytes((3,)) + struct.pack(">H", ARRAY_BYTES) + values + trailer)
    parts["StaticField"] = bytes((static[0],)) + struct.pack(">H", len(body)) + body

    directory = bytearray(parts["Directory"])
    # component_sizes start at offset 3; StaticField is tag 8, slot 7.
    sizes_at = 3
    directory[sizes_at + 2 * 7:sizes_at + 2 * 8] = struct.pack(">H", len(body))
    # static_field_size_info follows the CAP 2.1 11-entry size table:
    # image_size, array_init_count, array_init_size.
    info_at = sizes_at + 2 * 11
    image, init_count, init_size = struct.unpack(">HHH", directory[info_at:info_at + 6])
    assert init_count == 1 and init_size == old_count, (image, init_count, init_size)
    directory[info_at + 4:info_at + 6] = struct.pack(">H", ARRAY_BYTES)
    parts["Directory"] = bytes(directory)
    code = b"".join(parts[name] for name in vpcd.COMPONENTS if name in parts)
    return code, aid


def rejects_before_store(log_path: Path, start: int) -> bool:
    text = log_path.read_bytes()[start:].decode("latin-1")
    return "VPCD:CAP_LOAD_REJECT" in text


# 2026-12-19 review: require positive evidence that the failure is the static
# array initializer's own allocation (32,000 data bytes plus the 18-byte
# persistent record header), not some other refusal.
STATIC_INIT_REQUEST = ARRAY_BYTES + 18


def static_init_exhausted(log_path: Path, start: int) -> bool:
    text = log_path.read_bytes()[start:].decode("latin-1")
    return f"CHOUPI:FS_OUT_OF_FLASH request={STATIC_INIT_REQUEST} " in text


def main() -> int:
    subprocess.run([str(ROOT / "tools/build-load-only-static-fixture")],
                   cwd=ROOT, check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    failures = 0

    def expect(label: str, ok: bool) -> None:
        nonlocal failures
        print(f"TEST:{'PASS' if ok else 'FAIL'} {label}", flush=True)
        failures += not ok

    name = "load-static-init-exhaustion-vpcd"
    with empty_card_session(name) as (connection, scp):
        logs = sorted((ROOT / "artifacts/logs").glob(f"{name}-*.log"))
        log_path = logs[-1]
        loaded: list[bytes] = []
        refused_code = refused_aid = None
        for index in range(MAX_LIBRARIES):
            code, aid = big_library(index)
            mark = log_path.stat().st_size
            try:
                response = vpcd.load_package(scp, code, aid, (0x9000,) + REFUSED)
            except RuntimeError as error:
                print(f"TEST:TRACE LOAD {index} {error}")
                expect(f"library {index} LOAD ends with a status", False)
                break
            status = int.from_bytes(response[-2:], "big")
            if status == 0x9000:
                loaded.append(aid)
                print(f"TEST:TRACE library {index} loaded ({len(code)} bytes)")
                continue
            print(f"TEST:TRACE library {index} LOAD status {status:04X}")
            refused_code, refused_aid = code, aid
            pre_store = rejects_before_store(log_path, mark)
            print(f"TEST:TRACE library {index} refused pre_store={int(pre_store)}")
            expect("the exhausting LOAD fails after the CAP-store write "
                   "(no VPCD:CAP_LOAD_REJECT)", not pre_store)
            expect("the refusal is the static initializer allocation running "
                   f"out of flash (CHOUPI:FS_OUT_OF_FLASH request={STATIC_INIT_REQUEST})",
                   static_init_exhausted(log_path, mark))
            break
        expect("at least one library loads before storage runs out",
               len(loaded) >= 1)
        expect("a library LOAD runs out of persistent storage",
               refused_aid is not None)
        if refused_aid is None:
            print(f"TEST:SUMMARY pass=0 fail={failures}")
            return 1
        listing = vpcd.get_status(scp, 0x20)
        expect("the refused library is absent from GET STATUS",
               refused_aid not in listing)
        expect("every earlier library is still listed",
               all(aid in listing for aid in loaded))
        # Free one library; the identical LOAD must now succeed (the stale
        # record would make package_exists refuse it).
        vpcd.delete_object(scp, loaded[-1], False, "DELETE one library")
        expect("the deleted library is gone",
               loaded[-1] not in vpcd.get_status(scp, 0x20))
        try:
            vpcd.load_package(scp, refused_code, refused_aid)
            retried = True
        except RuntimeError as error:
            print(f"TEST:TRACE retry {error}")
            retried = False
        expect("the identical LOAD succeeds once storage is free", retried)
        expect("the retried library is listed",
               refused_aid in vpcd.get_status(scp, 0x20))
        for aid in [refused_aid] + loaded[:-1]:
            vpcd.delete_object(scp, aid, False, f"DELETE {aid.hex()}")
        expect("all libraries delete cleanly",
               not any(aid in vpcd.get_status(scp, 0x20)
                       for aid in [refused_aid] + loaded))
    total_label = "pass" if failures == 0 else "fail"
    print(f"TEST:SUMMARY result={total_label} fail={failures}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
