#!/usr/bin/env python3
"""Inventory generated ARM ROM methods and check the linked ROM payload."""

from collections import Counter
import hashlib
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

repo = Path(__file__).resolve().parents[1]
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
print(f"Linked ROM filesystem SHA-256: {hashlib.sha256(generated_rom).hexdigest()}")
print(f"Native signatures: {cases}")
print(f"Remaining concrete Java signatures: {len(java)}")
for package, count in sorted(Counter(key[0] for key in java).items()):
    print(f"{count:3} {package}")
print()
for key in sorted(java):
    print(" | ".join(key))
