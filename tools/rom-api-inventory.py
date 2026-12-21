#!/usr/bin/env python3
"""Inventory generated ARM ROM methods and check the linked ROM payload."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from rom_method_records import jca_method_names, native_table, rom_method_check

repo = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--json", type=Path, help="write the classified inventory as JSON")
parser.add_argument("--check", action="store_true",
                    help="fail on any ROM Java body or manifest/binding mismatch (INV-03)")
parser.add_argument("--manifest", type=Path, default=repo / "config/inv03-migration.json")
parser.add_argument("--quiet", action="store_true", help="print only the summary")
args = parser.parse_args()
build = repo / "build"
root = build / "choupi-pc"
arm = build / "arm"
symbol_names = {"__flash_binary_start", "choupi_rommask_start", "choupi_rommask_end"}
symbols = {}
for line in subprocess.check_output(["readelf", "-sW", arm / "pico2_choupi.elf"], text=True).splitlines():
    fields = line.split()
    if fields and fields[-1] in symbol_names:
        symbols[fields[-1]] = int(fields[1], 16)
if set(symbols) != symbol_names:
    raise SystemExit("Cannot locate the linked ARM ROM filesystem")
flash_base = symbols["__flash_binary_start"]
start = symbols["choupi_rommask_start"] - flash_base
end = symbols["choupi_rommask_end"] - flash_base
firmware = (arm / "pico2_choupi.bin").read_bytes()
with TemporaryDirectory(dir=arm) as temp:
    extracted = Path(temp) / "rom.bin"
    subprocess.run([repo / "tools/extract-rom-filesystem", root / "flash", extracted],
                   check=True, stdout=subprocess.DEVNULL)
    generated_rom = extracted.read_bytes()
if not 0 <= start < end <= len(firmware) or firmware[start:end] != generated_rom:
    raise SystemExit("Generated ROM filesystem differs from the linked ARM firmware")

bindings = {tuple(line.split("|")[:3])
            for line in (build / "javacard-support/javacard-native-methods.txt").read_text().splitlines()}
header = (root / "jni.hpp").read_bytes()
assert header == (build / "arm/choupi-generated/jni.hpp").read_bytes()
native = set()
all_jca = set()
java = set()
for path in sorted((root / "javacard-api").rglob("*.jca")):
    package = class_name = None
    for line in path.read_text().splitlines():
        words = line.split()
        if not words:
            continue
        if words[0] == ".package":
            package = words[1]
        elif line.startswith(("\t.class ", "\t.interface ")) and words[0] in {".class", ".interface"}:
            end = next(i for i, word in enumerate(words) if word in {"extends", "implements", "{"})
            class_name = words[end - (2 if words[end - 1].isdigit() else 1)]
        elif words[0] == ".method":
            signature = next(word for word in words if "(" in word)
            key = package, class_name, f"{class_name}/{signature}"
            all_jca.add(key)
            if key in bindings or "native" in words:
                native.add(key)
            elif "abstract" not in words:
                java.add(key)

for line in header.decode().splitlines():
    if "Calling the method " not in line:
        continue
    full = line.split()[-1]
    name, desc = full.split("(", 1)
    package, cls, method = name.rsplit(".", 2)
    key = package, cls, cls + "/" + method + "(" + desc.replace(".", "/")
    assert key in all_jca, key
    native.add(key)
    java.discard(key)
cases = len(re.findall(rb"^    case ", header, re.M))
assert len(native) == cases, (len(native), cases)
rom_sha256 = hashlib.sha256(generated_rom).hexdigest()
profile = next(
    (line.split('"')[1] for line in (build / "javacard-support/javacard-support.h").read_text().splitlines()
     if line.startswith("#define JC_SUPPORT_PROFILE ")), "unknown")
firmware_sha256 = hashlib.sha256(firmware).hexdigest()
print(f"Profile: {profile}")
print(f"Linked ROM filesystem SHA-256: {rom_sha256}")
print(f"Native signatures: {cases}")
print(f"Remaining concrete Java signatures: {len(java)}")
if not args.quiet:
    for package, count in sorted(Counter(key[0] for key in java).items()):
        print(f"{count:3} {package}")
    print()
    for key in sorted(java):
        print(" | ".join(key))


manifest = json.loads(args.manifest.read_text()) if args.manifest.exists() else {"methods": []}
entries = {(m["package"], m["class"], m["signature"]): m for m in manifest["methods"]}
if args.json:
    records = []
    for key in sorted(all_jca):
        entry = entries.get(key, {})
        kind = "native" if key in native else "java" if key in java else "abstract"
        if kind == "abstract" and not entry:
            continue
        records.append({"package": key[0], "class": key[1], "signature": key[2],
                        "implementation": kind,
                        "phase": entry.get("phase"), "category": entry.get("category"),
                        "status": entry.get("status"), "evidence": entry.get("evidence")})
    args.json.write_text(json.dumps({
        "profile": profile, "rom_sha256": rom_sha256, "firmware_sha256": firmware_sha256,
        "native": cases, "java": len(java), "methods": records}, indent=1) + "\n")
if args.check:
    # INV-03 gate: every remaining Java body must be an approved manifest entry,
    # and every entry marked native must have a native binding in this image.
    # Support profiles leave out whole optional classes, so a manifest entry
    # whose class this image does not contain is profile-absent. A missing
    # method of a class that is present is still an error.
    errors = []
    absent = 0
    present_classes = {key[:2] for key in all_jca}
    # Phase 10: no ROM method may keep a Java implementation body, and the
    # manifest can no longer approve one.
    for key in sorted(java):
        errors.append("Java implementation body: " + " | ".join(key))
    for key, entry in sorted(entries.items()):
        if entry["status"] in {"java", "native"} and key[:2] not in present_classes:
            absent += 1
            continue
        if entry["status"] == "java":
            errors.append("manifest approves a Java body (not allowed): " + " | ".join(key))
        if entry["status"] == "native" and key not in native:
            errors.append("manifest lists native but image lacks binding: " + " | ".join(key))
        if entry["status"] == "removed" and key in all_jca:
            errors.append("manifest lists removed but method still present: " + " | ".join(key))
    # Independent check of the linked ROM method records (Phase 10).
    natives = native_table(header.decode(),
                           (build / "javacard-support/javacard-rom-metadata.h").read_text())
    method_names = jca_method_names(
        [path.read_text() for path in sorted((root / "javacard-api").rglob("*.jca"))],
        (build / "javacard-support/javacard-rom-metadata.h").read_text())
    rom_counts, rom_stubs, rom_errors = rom_method_check(generated_rom, natives, method_names)
    if len(natives) != cases:
        errors.append(f"dispatch table maps {len(natives)} of {cases} native indices")
    errors += ["ROM record: " + error for error in rom_errors]
    unresolved = sorted(set(range(cases)) - set(rom_stubs))
    stray = sorted(index for index in rom_stubs if index >= cases or rom_stubs[index] > 1)
    errors += [f"ROM native index {index} has no trampoline" for index in unresolved]
    errors += [f"ROM native index {index} is out of range or repeated" for index in stray]
    if rom_counts["java"] != len(java):
        errors.append(f"ROM holds {rom_counts['java']} Java bodies but the sources list {len(java)}")
    for error in errors:
        print("ROM_NATIVE_CHECK:ERROR " + error)
    print(f"rom_java_bodies={rom_counts['java']} rom_native_trampolines={rom_counts['native']} "
          f"rom_abstract_methods={rom_counts['abstract']}")
    print(f"unresolved_native_bindings={len(unresolved) + len(stray)}")
    print(f"unexpected_bytecode_methods={rom_counts['unexpected']}")
    print(f"java_implementation_methods={len(java)}")
    print(f"profile_absent_manifest_methods={absent}")
    print(f"ROM_NATIVE_CHECK:{'FAIL' if errors else 'PASS'} profile={profile} errors={len(errors)}")
    if errors:
        raise SystemExit(1)
