#!/usr/bin/env python3
"""Extract generated ROM package/class/field indexes for native modules."""

from __future__ import annotations

import argparse
from pathlib import Path
import re


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--jni-header", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    header = args.jni_header.read_text(encoding="utf-8")
    definitions = re.findall(
        r"^#define ROM_(?:PACKAGE_INDEX|CLASS_INDEX|CLASS_EXPORT_TOKEN|FIELD_INDEX)_[A-Z0-9_]+ 0x[0-9A-Fa-f]+$",
        header,
        flags=re.MULTILINE,
    )
    if not definitions:
        parser.error(f"no ROM metadata macros found in {args.jni_header}")
    # Inventory G21: the generated dispatcher has no default case and its
    # indices have gaps, so record which indices it actually handles.
    values = dict(re.findall(r"^#define ([\w$]+)\s+(0x[0-9A-Fa-f]+)$", header,
                             flags=re.MULTILINE))
    natives = sorted({int(values[name], 16)
                      for name in re.findall(r"case ([\w$]+):", header)})
    if not natives:
        parser.error(f"no native dispatcher cases found in {args.jni_header}")
    limit = natives[-1] + 1
    bitmap = [0] * ((limit + 7) // 8)
    for index in natives:
        bitmap[index // 8] |= 1 << (index % 8)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    generated = (
        "/* Generated from the ROM-mask JNI header; do not edit. */\n#pragma once\n"
        + "\n".join(definitions)
        + "\n#ifdef __cplusplus\n"
        + f"inline constexpr unsigned kRomNativeMethodIndexLimit = {limit};\n"
        + "inline constexpr unsigned char kRomNativeMethodIndexBitmap[] = {"
        + ", ".join(f"0x{b:02x}" for b in bitmap) + "};\n"
        + "inline constexpr bool isKnownNativeMethodIndex(int index) {\n"
        + "  return index >= 0 && static_cast<unsigned>(index) < kRomNativeMethodIndexLimit &&\n"
        + "         ((kRomNativeMethodIndexBitmap[index / 8] >> (index % 8)) & 1) != 0;\n"
        + "}\n#endif\n"
    )
    encoded = generated.encode("utf-8")
    if not args.output.is_file() or args.output.read_bytes() != encoded:
        args.output.write_bytes(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
