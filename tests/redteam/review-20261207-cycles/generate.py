#!/usr/bin/env python3
"""Generate Phase 6 CAP load-code images from existing review fixtures."""
import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/review-20261207-cycles"
sys.path.insert(0, str(ROOT / "tests/integration"))
import interface_only_library_vpcd_test as cap  # noqa: E402
import import_cycle_vpcd_test as two_cycle  # noqa: E402
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

BASE = ROOT / "build/interface-only-library/out/ifonly/javacard/ifonly.cap"
LOOKUP = ROOT / "build/lookup-aid-fixture/cap/lookup/javacard/lookup.cap"
CLIENT = ROOT / "build/load-only-static-fixture/client-cap/lostatic/client/javacard/client.cap"
TABLES = ROOT / "build/load-only-static-fixture/tables-cap/lostatic/tables/javacard/tables.cap"
DUMMY = ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin"
FIXTURES = OUT / "fixtures"
FIXTURES.mkdir(exist_ok=True)
FRAMEWORK = bytes.fromhex("060107A0000000620101")

with ZipFile(BASE) as archive:
    base = {name.rsplit("/", 1)[1][:-4]: archive.read(name)
            for name in archive.namelist() if name.endswith(".cap")}
base.pop("Descriptor")
assert base["Header"][12] == 8
assert base["Header"][13:21] == bytes.fromhex("A000000151000601")


def load_only(aid: bytes, partners: tuple[bytes, ...]) -> bytes:
    assert len(aid) == 8 and all(len(partner) == 8 for partner in partners)
    header = bytearray(base["Header"])
    header[13:21] = aid
    payload = bytearray([len(partners) + 1])
    for partner in partners:
        payload.extend(bytes([0, 1, len(partner)]) + partner)
    payload.extend(FRAMEWORK)
    image = cap.assemble(dict(base, Header=bytes(header),
                              Import=cap.component(4, bytes(payload))))
    assert image[12:21] == bytes([8]) + aid
    return image


def append_import(image: bytes, aid: bytes) -> bytes:
    parts = []
    cursor = 0
    while cursor < len(image):
        size = int.from_bytes(image[cursor + 1:cursor + 3], "big")
        part = bytearray(image[cursor:cursor + 3 + size])
        parts.append(part)
        cursor += len(part)
    assert cursor == len(image)
    imp = next(part for part in parts if part[0] == 4)
    old_size = int.from_bytes(imp[1:3], "big")
    entry = bytes([1, 1, len(aid)]) + aid
    imp[1:3] = struct.pack(">H", old_size + len(entry))
    imp[3] += 1
    imp.extend(entry)
    directory = next(part for part in parts if part[0] == 2)
    offset = 3 + 2 * cap.DIRECTORY_INDEX["Import"]
    directory[offset:offset + 2] = struct.pack(">H", old_size + len(entry))
    return b"".join(parts)


images = {}
aids = {}
for length in (3, 4):
    cycle_aids = tuple(bytes.fromhex(f"A00000015108{length:02X}{index:02X}")
                       for index in range(1, length + 1))
    aids[f"cycle{length}"] = [aid.hex().upper() for aid in cycle_aids]
    for index, aid in enumerate(cycle_aids):
        partner = cycle_aids[(index + 1) % length]
        images[f"cycle{length}-{chr(65 + index)}.bin"] = load_only(aid, (partner,))
external = bytes.fromhex("A00000015108037F")
aids["external"] = external.hex().upper()
images["external.bin"] = load_only(external, (bytes.fromhex(aids["cycle3"][0]),))
images["independent.bin"] = cap.assemble(base)
aids["independent"] = base["Header"][13:21].hex().upper()

client_code, client_aid, applets = vpcd.load_code(LOOKUP)
assert len(applets) == 1
images["instance-X.bin"] = append_import(client_code, bytes.fromhex(aids["cycle3"][0]))
images["applet-control.bin"] = client_code
aids["instance-X"] = client_aid.hex().upper()
aids["instance-applet"] = applets[0].hex().upper()

legacy_client, legacy_aid, legacy_applets = vpcd.load_code(CLIENT)
assert len(legacy_applets) == 1
images["legacy-client.bin"] = legacy_client
images["legacy-tables-cycle.bin"] = two_cycle.tables_code(legacy_aid)
aids["legacy-client"] = legacy_aid.hex().upper()
aids["legacy-applet"] = legacy_applets[0].hex().upper()
aids["legacy-tables"] = "A00000015100000A"

for name, image in images.items():
    path = FIXTURES / name
    path.write_bytes(image)
    print(f"FIXTURE path={path} bytes={len(image)} sha256={hashlib.sha256(image).hexdigest()}")
shutil.copyfile(DUMMY, OUT / "dummy-load-code.bin")
manifest = OUT / "fixture-manifest.json"
manifest.write_text(json.dumps({
    "aids": aids,
    "images": {name: {"bytes": len(image), "sha256": hashlib.sha256(image).hexdigest()}
               for name, image in images.items()},
    "sources": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (BASE, LOOKUP, CLIENT, TABLES, DUMMY)},
}, indent=2) + "\n")
print(f"MANIFEST path={manifest} sha256={hashlib.sha256(manifest.read_bytes()).hexdigest()}")
