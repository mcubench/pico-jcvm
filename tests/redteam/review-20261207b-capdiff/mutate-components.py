#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

BASE = Path(__file__).resolve().parents[3] / "build/review-20261207b-capdiff"
COMPONENTS = ("Header", "Directory", "Applet", "Import", "ConstantPool", "Class",
              "Method", "StaticField", "RefLocation", "Export", "Descriptor")


def components(source, folder):
    with ZipFile(source) as cap:
        return {name: cap.read(f"{folder}/{name}.cap")
                for name in COMPONENTS if f"{folder}/{name}.cap" in cap.namelist()}


semantic_parts = components(BASE / "sources/semantic-source.cap", "capdiff/fixture/javacard")
library_parts = components(BASE / "sources/library-source.cap", "capdiff/lib/javacard")
semantic = b"".join(semantic_parts.values())
library = b"".join(library_parts.values())


def locate(code, tag, occurrence=0):
    offset = 0
    seen = 0
    while offset < len(code):
        if len(code) - offset < 3:
            raise ValueError("invalid input frame")
        size = int.from_bytes(code[offset + 1:offset + 3], "big")
        end = offset + 3 + size
        if end > len(code):
            raise ValueError("truncated input frame")
        if code[offset] == tag:
            if seen == occurrence:
                return offset, end
            seen += 1
        offset = end
    raise ValueError(f"missing tag {tag}")


def patch(code, tag, payload_offset, value):
    start, end = locate(code, tag)
    index = start + 3 + payload_offset
    if index + len(value) > end:
        raise ValueError("mutation exceeds component")
    result = bytearray(code)
    result[index:index + len(value)] = value
    return bytes(result)


def replace_component(code, tag, replacement):
    start, end = locate(code, tag)
    return code[:start] + replacement + code[end:]


def descriptor_layout(code):
    start, end = locate(code, 11)
    payload = code[start + 3:end]
    offset = 1
    classes = []
    for _ in range(payload[0]):
        interfaces = payload[offset + 4]
        fields = int.from_bytes(payload[offset + 5:offset + 7], "big")
        methods = int.from_bytes(payload[offset + 7:offset + 9], "big")
        classes.append(offset)
        offset += 9 + 2 * interfaces + 7 * fields + 12 * methods
    return start, payload, classes, offset


cases = []


def emit(name, family, code, expected_load, source, note):
    path = BASE / "cases" / f"m-{name}.bin"
    path.write_bytes(code)
    package = "A000000161000000" if source == "semantic" else "A000000162000000"
    applet = "A00000016100000001" if source == "semantic" else None
    cases.append({
        "name": name, "family": family, "path": str(path), "source": source,
        "expected_load": expected_load, "package_aid": package, "applet_aid": applet,
        "note": note, "bytes": len(code), "sha256": hashlib.sha256(code).hexdigest(),
    })
    print(f"MUTATION:HASH case={name} family={family} expected_load={expected_load} "
          f"sha256={cases[-1]['sha256']} bytes={len(code)}")


# Duplicate and optional components.
start, end = locate(semantic, 11)
emit("duplicate-descriptor", "duplicate_optional", semantic + semantic[start:end], "reject", "semantic", "duplicate tag 11 at final component")
start, end = locate(semantic, 2)
emit("duplicate-directory", "duplicate_optional", semantic[:end] + semantic[start:end] + semantic[end:], "reject", "semantic", "second Directory immediately after first")
emit("optional-debug-component", "duplicate_optional", semantic + bytes.fromhex("0C0000"), "reject", "semantic", "zero-length standard Debug tag 12")
export_start, export_end = locate(library, 10)
emit("omit-export-with-header-flag", "duplicate_optional", library[:export_start] + library[export_end:], "accept", "library", "optional Export absent while Header ACC_EXPORT remains set; Directory entry kept unchanged")

# Framing lengths and Directory-reported lengths.
emit("header-size-plus-one", "length_disagreement", patch(semantic, 1, -2, b"\x00\x13"), "reject", "semantic", "Header payload says 19 but only 18 bytes precede Directory")
descriptor_size = end - start - 3
emit("directory-descriptor-size-minus-one", "length_disagreement", patch(semantic, 2, 20, (descriptor_size - 1).to_bytes(2, "big")), "reject", "semantic", f"Directory Descriptor size {descriptor_size - 1} versus component {descriptor_size}")
emit("directory-static-array-count-two", "count_disagreement", patch(semantic, 2, 24, b"\x00\x02"), "reject", "semantic", "Directory static array_init_count 2 versus StaticField 1")

# Cross-component and Descriptor counts.
emit("applet-count-two", "count_disagreement", patch(semantic, 3, 0, b"\x02"), "reject", "semantic", "Applet count 2 with one record versus Directory count 1")
desc_start, desc_payload, desc_classes, types_offset = descriptor_layout(semantic)
cp_start, cp_end = locate(semantic, 5)
cp_count = int.from_bytes(semantic[cp_start + 3:cp_start + 5], "big")
emit("descriptor-cp-count-plus-one", "count_disagreement", patch(semantic, 11, types_offset, (cp_count + 1).to_bytes(2, "big")), "reject", "semantic", f"Descriptor CP type count {cp_count + 1} versus ConstantPool {cp_count}")
emit("descriptor-class-count-low", "count_disagreement", patch(semantic, 11, 0, b"\x04"), "reject", "semantic", "Descriptor class count 4 versus Class records 5")
emit("descriptor-class-count-high", "count_disagreement", patch(semantic, 11, 0, b"\x06"), "reject", "semantic", "Descriptor class count 6 versus Class records 5")

# Truncated final component.
emit("final-descriptor-truncate-one", "truncated_final", semantic[:-1], "reject", "semantic", "one byte removed from final Descriptor")
final_start, final_end = locate(semantic, 11)
emit("final-descriptor-frame-only", "truncated_final", semantic[:final_start + 3], "reject", "semantic", "only final Descriptor tag/size retained; 500 payload bytes removed")

# Bounded extreme counters; image remains below 2 KiB in every semantic case.
emit("extreme-cp-count", "bounded_extreme", patch(semantic, 5, 0, b"\xFF\xFF"), "reject", "semantic", "ConstantPool count 65535 with 36 records")
emit("extreme-descriptor-field-count", "bounded_extreme", patch(semantic, 11, desc_classes[0] + 5, b"\xFF\xFF"), "reject", "semantic", "first Descriptor class field_count 65535")
emit("extreme-descriptor-method-count", "bounded_extreme", patch(semantic, 11, desc_classes[0] + 7, b"\xFF\xFF"), "reject", "semantic", "first Descriptor class method_count 65535")
emit("extreme-applet-count", "bounded_extreme", patch(semantic, 3, 0, b"\xFF"), "reject", "semantic", "Applet count 255 with one record")

# Class/Export/ConstantPool/Descriptor conflicts.
emit("export-class-offset-one", "class_export_cp_conflict", patch(library, 10, 1, b"\x00\x01"), "reject", "library", "Export class offset 1 is not a Class record start")
emit("export-method-offset-nine", "class_export_cp_conflict", patch(library, 10, 7, b"\x00\x09"), "reject", "library", "Export method offset 9 differs from Descriptor method offset 8")
emit("library-cp-rom-token-one", "class_export_cp_conflict", patch(library, 5, 5, b"\x01"), "accept", "library", "alternate external ROM StaticMethodref token 1; positive import-resolution control, not an own-Export conflict")
emit("descriptor-class-ref-one", "class_export_cp_conflict", patch(semantic, 11, desc_classes[0] + 2, b"\x00\x01"), "reject", "semantic", "Descriptor this_class_ref 1 differs from Class record offset 0")

manifest = {
    "source_head": "3983a7945e4dc9a0e03683a4ccb62f97dece0767",
    "sources": {
        "semantic": {"path": str(BASE / "sources/semantic-source.cap"), "sha256": hashlib.sha256((BASE / "sources/semantic-source.cap").read_bytes()).hexdigest()},
        "library": {"path": str(BASE / "sources/library-source.cap"), "sha256": hashlib.sha256((BASE / "sources/library-source.cap").read_bytes()).hexdigest()},
    },
    "controls": [
        {"name": "semantic-present", "path": str(BASE / "cases/semantic-present.bin"), "package_aid": "A000000161000000", "applet_aid": "A00000016100000001", "sha256": hashlib.sha256((BASE / "cases/semantic-present.bin").read_bytes()).hexdigest()},
        {"name": "semantic-free", "path": str(BASE / "cases/semantic-free.bin"), "package_aid": "A000000161000000", "applet_aid": "A00000016100000001", "sha256": hashlib.sha256((BASE / "cases/semantic-free.bin").read_bytes()).hexdigest()},
        {"name": "library-present", "path": str(BASE / "cases/library-present.bin"), "package_aid": "A000000162000000", "applet_aid": None, "sha256": hashlib.sha256((BASE / "cases/library-present.bin").read_bytes()).hexdigest()},
    ],
    "cases": cases,
}
path = BASE / "manifest.json"
path.write_text(json.dumps(manifest, indent=2) + "\n")
print(f"MUTATION:SUMMARY cases={len(cases)} max_bytes={max(c['bytes'] for c in cases)} manifest={path}")
