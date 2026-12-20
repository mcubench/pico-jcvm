#!/usr/bin/env python3
"""Extract generated ROM package/class/field indexes for native modules."""

from __future__ import annotations

import argparse
from pathlib import Path
import re

# Natives that produce a SensitiveResult (they reset it, then may set it).
# The dispatcher resets the result before converting their arguments, so a
# conversion failure (null or foreign array) cannot leave the previous result
# assertable (RV-20261106-25, FLT-02). Set-only and assertion natives are not
# listed. check_sensitive_producers keeps this list in step with the sources.
SENSITIVE_PRODUCERS = frozenset("""
runtime_RuntimeBridge_makeGlobalArray runtime_RuntimeBridge_getAID
runtime_RuntimeBridge_lookupAID runtime_RuntimeBridge_getPreviousContextAID
runtime_RuntimeBridge_getAppletShareableInterfaceObject
runtime_RuntimeBridge_isIntegritySensitive javacard_framework_Util_arrayCompare
javacard_framework_Util_setShort javacard_framework_Util_arrayFill
javacard_framework_Util_arrayFillNonAtomic
javacard_framework_Util_arrayCopy javacard_framework_Util_arrayCopyNonAtomic
javacard_framework_AID_init javacard_framework_AID_getBytes
javacard_framework_AID_getPartialBytes javacard_security_Checksum_doFinal
javacardx_crypto_Cipher_update javacardx_crypto_Cipher_doFinal
javacardx_crypto_AEADCipher_retrieveTag javacardx_crypto_AEADCipher_verifyTag
javacard_security_KeyBuilder_buildKey javacard_security_MessageDigest_doFinal
javacardx_security_pqc_PQCKeyFactory_buildKey
javacardx_crypto_kem_KEMImpl_encapsulate javacardx_crypto_kem_KEMImpl_decapsulate
javacard_security_SecureRandomData_nextBytes javacard_security_RandomData_nextBytes
javacard_security_Signature_sign javacard_security_Signature_signPreComputedHash
javacard_security_Signature_verify javacard_security_Signature_verifyPreComputedHash
javacard_security_MessageDigest$OneShot_doFinal
javacard_security_InitializedMessageDigest$OneShot_doFinal
runtime_RuntimeBridge_oneShotRandom
javacard_security_RandomData$OneShot_generateData javacard_security_RandomData$OneShot_nextBytes
javacardx_crypto_Cipher$OneShot_doFinal
javacard_security_Signature$OneShot_sign javacard_security_Signature$OneShot_signPreComputedHash
javacard_security_Signature$OneShot_verify javacard_security_Signature$OneShot_verifyPreComputedHash
javacard_framework_SensitiveArrays_isIntegritySensitive
javacard_framework_SensitiveArrays_isIntegritySensitiveArraysSupported
""".split())
# The result-handling bridge and the install entry (main.cpp) are not natives
# that produce a result.
NOT_PRODUCERS = frozenset({"runtime_RuntimeBridge_resetSensitiveResult",
                           "javacardx_security_SensitiveResult_reset",
                           "runtime_install_method"})


def check_sensitive_producers(source_dir: Path) -> list[str]:
    """Native functions in source_dir that reset the result but are unlisted."""
    missing = []
    for source in sorted(source_dir.glob("*.cpp")):
        current = None
        for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.match(r"^[A-Za-z_][\w:<> ]*?\b((?:javacard|javacardx|runtime)_\w+)\s*\(", line)
            if match:
                current = match.group(1)
            if (current and "resetSensitiveResult()" in line and
                    current not in SENSITIVE_PRODUCERS | NOT_PRODUCERS and
                    current not in missing):
                missing.append(current)
    return missing


def bitmap_source(name: str, indices: list[int]) -> str:
    limit = (indices[-1] + 1) if indices else 0
    bitmap = [0] * max(1, (limit + 7) // 8)
    for index in indices:
        bitmap[index // 8] |= 1 << (index % 8)
    return (f"inline constexpr unsigned k{name}Limit = {limit};\n"
            + f"inline constexpr unsigned char k{name}Bitmap[] = {{"
            + ", ".join(f"0x{b:02x}" for b in bitmap) + "};\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--jni-header", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    header = args.jni_header.read_text(encoding="utf-8")
    definitions = re.findall(
        r"^#define ROM_(?:PACKAGE_INDEX|CLASS_INDEX|CLASS_EXPORT_TOKEN|FIELD_INDEX|VIRTUAL_TOKEN|INTERFACE_EXPORT_TOKEN|INTERFACE_METHOD_TOKEN)_[A-Z0-9_]+ 0x[0-9A-Fa-f]+$",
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
    missing = check_sensitive_producers(Path(__file__).resolve().parents[1] / "choupi/src")
    if missing:
        parser.error("natives reset SensitiveResult but are not in "
                     f"SENSITIVE_PRODUCERS: {', '.join(missing)}")
    producers = sorted({
        int(values[case], 16)
        for case, body in re.findall(r"case ([\w$]+): \{(.*?)break;", header, flags=re.S)
        # [\w$]: OneShot natives have a $ in their names.
        if set(re.findall(r"(?<![\w$])([\w$]+)\(", body)) & SENSITIVE_PRODUCERS})
    if not producers:
        parser.error(f"no SensitiveResult producer cases found in {args.jni_header}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    generated = (
        "/* Generated from the ROM-mask JNI header; do not edit. */\n#pragma once\n"
        + "\n".join(definitions)
        + "\n#ifdef __cplusplus\n"
        + bitmap_source("RomNativeMethodIndex", natives)
        + "inline constexpr bool isKnownNativeMethodIndex(int index) {\n"
        + "  return index >= 0 && static_cast<unsigned>(index) < kRomNativeMethodIndexLimit &&\n"
        + "         ((kRomNativeMethodIndexBitmap[index / 8] >> (index % 8)) & 1) != 0;\n"
        + "}\n"
        + bitmap_source("RomSensitiveProducer", producers)
        + "inline constexpr bool isSensitiveResultProducerIndex(int index) {\n"
        + "  return index >= 0 && static_cast<unsigned>(index) < kRomSensitiveProducerLimit &&\n"
        + "         ((kRomSensitiveProducerBitmap[index / 8] >> (index % 8)) & 1) != 0;\n"
        + "}\n#endif\n"
    )
    encoded = generated.encode("utf-8")
    if not args.output.is_file() or args.output.read_bytes() != encoded:
        args.output.write_bytes(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
