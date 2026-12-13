#!/usr/bin/env python3
"""Inventory executable Java bodies in the generated ARM ROM inputs."""

from collections import Counter
from pathlib import Path
import re

build = Path(__file__).resolve().parents[1] / "build"
root = build / "choupi-pc"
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
print(f"Native signatures: {cases}")
print(f"Remaining concrete Java signatures: {len(java)}")
for package, count in sorted(Counter(key[0] for key in java).items()):
    print(f"{count:3} {package}")
print()
for key in sorted(java):
    print(" | ".join(key))
