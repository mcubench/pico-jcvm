#!/usr/bin/env python3
"""Generate load-only interface CAPs with pairwise cyclic imports."""
import hashlib
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/rtk-07"
sys.path.insert(0, str(ROOT / "tests/integration"))
import interface_only_library_vpcd_test as cap  # noqa: E402

BASE = ROOT / "build/interface-only-library/out/ifonly/javacard/ifonly.cap"
BASE_AID = bytes.fromhex("A000000151000601")
FRAMEWORK = bytes.fromhex("060107A0000000620101")

with ZipFile(BASE) as archive:
    base = {name.rsplit("/", 1)[1][:-4]: archive.read(name)
            for name in archive.namelist() if name.endswith(".cap")}
base.pop("Descriptor")
assert base["Header"][12] == 8
assert base["Header"][13:21] == BASE_AID
imports = base["Import"]
assert imports[:5] == bytes.fromhex("0400150200")
assert imports[5:8] == b"\x01\x07\xA0"  # beginning of first imported AID
assert imports[3] == 2 and imports[6] == 7  # count=2, first AID length=7
assert imports[14:] == FRAMEWORK


def generate(aid: bytes, partner: bytes) -> bytes:
    assert len(aid) == len(partner) == 8
    header = bytearray(base["Header"])
    header[13:21] = aid
    payload = bytes([2, 0, 1, 8]) + partner + FRAMEWORK
    image = cap.assemble(dict(base, Header=bytes(header), Import=cap.component(4, payload)))
    # Independent parse: exactly two imports, partner first, framework second.
    cursor = 0
    parts = {}
    while cursor < len(image):
        size = int.from_bytes(image[cursor + 1:cursor + 3], "big")
        parts[image[cursor]] = image[cursor:cursor + 3 + size]
        cursor += 3 + size
    assert cursor == len(image) and 11 not in parts
    assert parts[1][12:21] == bytes([8]) + aid
    emitted = parts[4]
    assert int.from_bytes(emitted[1:3], "big") == len(emitted) - 3 == 22
    assert emitted[3:7] == bytes([2, 0, 1, 8])
    assert emitted[7:15] == partner
    assert emitted[15:] == FRAMEWORK
    directory = parts[2]
    index = cap.DIRECTORY_INDEX["Import"]
    assert int.from_bytes(directory[3 + 2 * index:5 + 2 * index], "big") == 22
    assert int.from_bytes(directory[23:25], "big") == 0
    return image


all_images = {}
for pair in range(1, 5):
    a = bytes.fromhex(f"A00000015107{pair:02X}01")
    b = bytes.fromhex(f"A00000015107{pair:02X}02")
    for suffix, aid, partner in (("A", a, b), ("B", b, a)):
        image = generate(aid, partner)
        path = OUT / f"pair{pair:02d}-{suffix}.bin"
        path.write_bytes(image)
        all_images[aid] = image
        print(f"FIXTURE {path} package={aid.hex().upper()} imports={partner.hex().upper()} "
              f"bytes={len(image)} sha256={hashlib.sha256(image).hexdigest()}")
control = cap.assemble(base)
path = OUT / "ninth.bin"
path.write_bytes(control)
print(f"FIXTURE {path} package={BASE_AID.hex().upper()} bytes={len(control)} "
      f"sha256={hashlib.sha256(control).hexdigest()}")
