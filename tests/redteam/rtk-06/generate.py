#!/usr/bin/env python3
"""Generate Descriptor-free distinct-static-method RTK-06 load images."""
import hashlib
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "build/rtk-06"
sys.path.insert(0, str(ROOT / "tests/integration"))
import cap_method_body_deploy_caps as decode  # noqa: E402
import interface_only_library_vpcd_test as cap  # noqa: E402

BASE = ROOT / "build/same-cap-sibling-fixture/cap/samecap/javacard/samecap.cap"
# The sibling fixture grows with its tests, so the base sizes are read from the
# built CAP (derived below) instead of being pinned to one revision of it.


def components() -> dict[str, bytes]:
    with ZipFile(BASE) as archive:
        result = {name.rsplit("/", 1)[1][:-4]: archive.read(name)
                  for name in archive.namelist() if name.endswith(".cap")}
    result.pop("Descriptor")
    return result


def method_offset(pool: bytes, index: int) -> int:
    start = 5 + index * 4
    assert pool[start:start + 2] == b"\x06\x00"
    return int.from_bytes(pool[start + 2:start + 4], "big")


def generate(count: int) -> bytes:
    base = components()
    old_pool = bytearray(base["ConstantPool"])
    old_method = bytearray(base["Method"])
    old_count = int.from_bytes(old_pool[3:5], "big")
    old_size = int.from_bytes(old_method[1:3], "big")
    handlers = old_method[3]
    # Method component: u1 handler count, 8 bytes per handler, then the bodies;
    # new bodies are appended after the last existing byte.
    assert old_size == len(old_method) - 3 and len(old_method) > 3 + 1 + handlers * 8
    first_offset = len(old_method) - 3
    assert first_offset == old_size
    base_raw_size = len(cap.assemble(dict(base)))

    pool = old_pool[:]
    pool[3:5] = (old_count + count).to_bytes(2, "big")
    method = old_method[:]
    added_offsets = []
    for index in range(count):
        offset = first_offset + 3 * index
        assert offset <= 0xFFFF
        method += b"\x00\x00\x7A"
        pool += b"\x06\x00" + offset.to_bytes(2, "big")
        added_offsets.append(offset)
    result = cap.assemble(dict(
        base,
        ConstantPool=cap.component(5, bytes(pool[3:])),
        Method=cap.component(7, bytes(method[3:])),
    ))
    assert len(result) == base_raw_size + 7 * count <= 65535

    # Re-parse the emitted stream independently of the input component sizing.
    parsed = {}
    cursor = 0
    while cursor < len(result):
        tag = result[cursor]
        size = int.from_bytes(result[cursor + 1:cursor + 3], "big")
        parsed[tag] = result[cursor:cursor + 3 + size]
        cursor += 3 + size
    assert cursor == len(result) and 11 not in parsed
    directory = parsed[2]
    assert int.from_bytes(directory[23:25], "big") == 0  # Descriptor size
    for name, tag in (("ConstantPool", 5), ("Method", 7)):
        index = cap.DIRECTORY_INDEX[name]
        declared = int.from_bytes(directory[3 + 2 * index:5 + 2 * index], "big")
        assert declared == len(parsed[tag]) - 3
    emitted_pool = parsed[5]
    assert int.from_bytes(emitted_pool[3:5], "big") == old_count + count
    assert len(emitted_pool) == 5 + 4 * (old_count + count)
    emitted_method = parsed[7]
    assert len(emitted_method) == 3 + old_size + 3 * count
    # Each new CP entry independently resolves to one unique header + return.
    observed = [method_offset(emitted_pool, old_count + i) for i in range(count)]
    assert observed == added_offsets
    assert len(set(observed)) == count
    for offset in observed:
        assert emitted_method[3 + offset:6 + offset] == b"\x00\x00\x7A"
        assert decode.validate_instruction_boundaries(b"\x7A") == (0, 0, 0)
    print(f"GENERATE:PASS added={count} cp_count={old_count + count} "
          f"first_offset={first_offset} last_offset={observed[-1] if observed else 'none'} "
          f"unique_starts={len(set(observed))} size={len(result)}")
    return result


for n in (0, 8192):
    image = generate(n)
    path = OUT / f"methods-{n}.bin"
    path.write_bytes(image)
    print(f"FIXTURE {path} bytes={len(image)} sha256={hashlib.sha256(image).hexdigest()}")
