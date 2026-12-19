#!/usr/bin/env python3
"""APDU vectors for the Java Card 3.2 PQC probe (tests/fixtures/local/pqc_applet).

FN-DSA (CHOUPI extension, SPEC INV-07/26) signs with fresh randomness by
design, so its known answers are verifications of fixed reference c-fn-dsa
signatures (tests/fixtures/local/fndsa/fndsa-vectors.json, generated and
reproduced by tools/test-pqc-backend) plus sign/verify round trips.

Known-answer checks use the deterministic API paths with the committed NIST
ACVP subset: ML-KEM / ML-DSA key generation through seed expansion
(PQCKeyFactory.generateKeyPair(seed, pub, priv)), ML-KEM decapsulation, the
FIPS 203 encapsulation/decapsulation key checks, and ML-DSA verification
(pure with context, and external mu). Hedged signing and encapsulation draw
fresh randomness on the card, so they are checked by round trips. Large
outputs are compared through the probe's SHA-256 command.

vectors() returns (command bytes, expected response bytes, label) tuples; the
VPCD and PC/SC runners both consume it.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "tests/fixtures/external/nist-acvp/975de31e/pqc-subset.json"
FNDSA_VECTORS = ROOT / "tests/fixtures/local/fndsa/fndsa-vectors.json"

OK = b"\x90\x00"
NAME = {512: 0x0501, 768: 0x0502, 1024: 0x0503, 44: 0x0701, 65: 0x0702, 87: 0x0703}
KEM_SIZES = {512: (800, 1632, 768), 768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}
DSA_SIZES = {44: (1312, 2560, 2420), 65: (1952, 4032, 3309), 87: (2592, 4896, 4627)}
ATTR_PUBLIC, ATTR_PRIVATE, ATTR_SEED = 0x0000, 0x8000, 0x4000
ALG_ML_KEM, ALG_DHKEM = 2, 1
MODE_ENC, MODE_DEC, MODE_EXPAND = 1, 2, 0x1000
SIG_ML_DSA, SIG_ML_DSA_MU, SIG_ML_DSA_SEED, SIG_ML_DSA_MU_SEED = 21, 22, 23, 24
# CHOUPI FN-DSA extension (sdk-ext/choupi/pqcext/FNDSAConsts.java).
FN_NAME = {512: 0x7E01, 1024: 0x7E02}
FN_SIZES = {512: (897, 1345, 666), 1024: (1793, 2369, 1280)}
SIG_FN_DSA, SIG_FN_DSA_MU, TYPE_FN_DSA = 0x70, 0x71, 0x70
MODE_SIGN, MODE_VERIFY = 1, 2
# BUF layout in the probe applet (12288 bytes).
A, B, C, D = 0, 2600, 7300, 12032
SW_CRYPTO = 0x9C00
ILLEGAL_VALUE, UNINITIALIZED_KEY, NO_SUCH_ALGORITHM, INVALID_INIT, ILLEGAL_USE = 1, 2, 3, 4, 5


def sw(value: int) -> bytes:
    return value.to_bytes(2, "big")


def crypto(reason: int) -> bytes:
    return sw(SW_CRYPTO + reason)


def s16(*values: int) -> bytes:
    return b"".join((v & 0xFFFF).to_bytes(2, "big") for v in values)


def apdu(ins: int, p1: int = 0, p2: int = 0, data: bytes = b"", le: bool = False) -> bytes:
    command = bytes((0x80, ins, p1 & 0xFF, p2 & 0xFF))
    if data:
        command += bytes((len(data),)) + data
    if le:
        command += b"\x00"
    return command


class Builder:
    def __init__(self) -> None:
        self.cases: list[tuple[bytes, bytes, str]] = []

    def add(self, command: bytes, expected: bytes, label: str) -> None:
        self.cases.append((command, expected, label))

    def write(self, offset: int, data: bytes, label: str) -> None:
        for at in range(0, len(data), 240):
            chunk = data[at:at + 240]
            self.add(apdu(0x10, (offset + at) >> 8, (offset + at) & 0xFF, chunk), OK,
                     f"{label} write {at}/{len(data)}")

    def hash_is(self, offset: int, data: bytes, label: str) -> None:
        self.add(apdu(0x12, data=s16(offset, len(data)), le=True),
                 hashlib.sha256(data).digest() + OK, label)

    def read_is(self, offset: int, data: bytes, label: str) -> None:
        self.add(apdu(0x11, offset >> 8, offset & 0xFF, bytes((len(data),)), le=True),
                 data + OK, label)

    def build(self, slot: int, name: int, attributes: int, label: str,
              expected: bytes = OK) -> None:
        self.add(apdu(0x20, slot, 0, s16(name, attributes)), expected, label)

    def set_encoded(self, slot: int, offset: int, length: int, label: str,
                    expected: bytes = OK) -> None:
        self.add(apdu(0x21, slot, 0, s16(offset, length)), expected, label)

    def get_encoded(self, slot: int, offset: int, length: int, label: str) -> None:
        self.add(apdu(0x22, slot, 0, s16(offset), le=True), s16(offset + length) + OK,
                 label)

    def compare(self, off1: int, off2: int, length: int, equal: bool, label: str) -> None:
        self.add(apdu(0x13, data=s16(off1, off2, length), le=True),
                 bytes((1 if equal else 0,)) + OK, label)

    def info(self, slot: int, initialized: bool, kem: bool, number: int, length: int,
             name: int, private: bool, label: str, key_type: int | None = None) -> None:
        flags = (1 if private else 2) | (4 if kem and private else 0)
        key_type = key_type if key_type is not None else (44 if kem else 45)
        expected = bytes((1 if initialized else 0, key_type)) + s16(
            number, length, name) + bytes((flags,)) + OK
        self.add(apdu(0x25, slot, le=True), expected, label)


def kem_vectors(b: Builder, data: dict) -> None:
    by_kind = {}
    for group in data["groups"]:
        by_kind.setdefault((group["kind"], group["set"]), []).extend(group["cases"])
    for number in (512, 768, 1024):
        name = NAME[number]
        ek_len, dk_len, ct_len = KEM_SIZES[number]
        tag = f"ML-KEM-{number}"
        b.add(apdu(0x29, data=s16(name), le=True), s16(name) + OK,
              f"{tag} NamedParameterSpec.getInstance")
        b.build(0, name, ATTR_PUBLIC, f"{tag} buildKey public")
        b.build(1, name, ATTR_PRIVATE, f"{tag} buildKey private expanded")
        b.build(2, name, ATTR_PRIVATE | ATTR_SEED, f"{tag} buildKey private seed")
        b.info(2, False, True, number, 64, name, True, f"{tag} seed key info (empty)")
        # KeyGen KAT: d || z seed -> ek, dk (FIPS 203 Algorithm 16).
        for case in by_kind[("mlkem-keygen", number)]:
            label = f"{tag} keygen tc{case['tcId']}"
            ek, dk = bytes.fromhex(case["ek"]), bytes.fromhex(case["dk"])
            b.write(A, bytes.fromhex(case["d"] + case["z"]), label)
            b.set_encoded(2, A, 64, f"{label} setEncoded seed")
            b.add(apdu(0x24, 2, 0, bytes((0, 1))), OK, f"{label} expand seed")
            b.get_encoded(0, A, ek_len, f"{label} getEncoded ek")
            b.hash_is(A, ek, f"{label} ek matches ACVP")
            b.get_encoded(1, B, dk_len, f"{label} getEncoded dk")
            b.hash_is(B, dk, f"{label} dk matches ACVP")
            b.add(apdu(0x26, 2, 0, s16(C), le=True), s16(C + ek_len) + OK,
                  f"{label} getPublicKey from seed")
            b.hash_is(C, ek, f"{label} seed getPublicKey matches ek")
            b.add(apdu(0x26, 1, 0, s16(C), le=True), s16(C + ek_len) + OK,
                  f"{label} getPublicKey from expanded")
            b.hash_is(C, ek, f"{label} expanded getPublicKey matches ek")
        b.info(0, True, True, number, ek_len, name, False, f"{tag} public key info")
        b.info(1, True, True, number, dk_len, name, True, f"{tag} expanded key info")
        # Decapsulation KAT (includes implicit-rejection cases).
        b.add(apdu(0x30, data=s16(ALG_ML_KEM, name, MODE_DEC), le=True), b"\x02" + OK,
              f"{tag} KEM.getInstance decapsulation")
        for case in by_kind[("mlkem-decaps", number)]:
            label = f"{tag} decaps tc{case['tcId']}"
            b.write(A, bytes.fromhex(case["dk"]), label)
            b.set_encoded(1, A, dk_len, f"{label} setEncoded dk")
            b.write(B, bytes.fromhex(case["c"]), label)
            b.add(apdu(0x32, 1, 0, s16(B, C), le=True), s16(32) + OK, f"{label} decapsulate")
            b.read_is(C, bytes.fromhex(case["k"]), f"{label} shared secret matches ACVP")
            b.add(apdu(0x32, 1, 1, s16(B, 0, 32), le=True), s16(32) + OK,
                  f"{label} decapsulate into AES-256 key")
            b.add(apdu(0x33, le=True), bytes.fromhex(case["k"]) + OK,
                  f"{label} AES key holds shared secret")
        b.add(apdu(0x32, 2, 0, s16(B, C), le=True), crypto(ILLEGAL_VALUE),
              f"{tag} decapsulate seed key without MODE_EXPAND")
        b.add(apdu(0x32, 1, 1, s16(B, 0, 16), le=True), crypto(ILLEGAL_VALUE),
              f"{tag} decapsulate 16 bytes into AES-256 key")
        b.add(apdu(0x31, 1, 0, s16(0, 0, B, C), le=True), b"\x9E\x03",
              f"{tag} decapsulation-only KEM is not an Encapsulator")
        # FIPS 203 7.2 / 7.3 key checks through setEncoded.
        for kind, slot, field in (("mlkem-encapsulationKeyCheck", 0, "ek"),
                                  ("mlkem-decapsulationKeyCheck", 1, "dk")):
            for case in by_kind[(kind, number)]:
                label = f"{tag} {field} check tc{case['tcId']}"
                value = bytes.fromhex(case[field])
                b.write(A, value, label)
                b.set_encoded(slot, A, len(value), f"{label} setEncoded",
                              OK if case["testPassed"] else crypto(ILLEGAL_VALUE))
        # Fresh key pair, encapsulate (random) and decapsulate both ways.
        b.add(apdu(0x23, 0, 1), OK, f"{tag} PQCKeyFactory.generateKeyPair")
        b.add(apdu(0x30, data=s16(ALG_ML_KEM, name, MODE_ENC | MODE_DEC | MODE_EXPAND),
                   le=True), b"\x03" + OK, f"{tag} KEM.getInstance dual+expand")
        for producer in range(6):
            b.add(apdu(0x34, producer, le=True), b"\x01" + OK,
                  f"{tag} KEM SensitiveResult reset on conversion failure {producer}")
        b.add(apdu(0x31, 1, 0, s16(0, 0, B, C), le=True), s16(ct_len, ct_len, 32) + OK,
              f"{tag} encapsulate to PublicKey")
        b.add(apdu(0x32, 1, 0, s16(B, C + 32), le=True), s16(32) + OK,
              f"{tag} decapsulate fresh ciphertext")
        b.compare(C, C + 32, 32, True, f"{tag} encapsulate/decapsulate secrets agree")
        b.get_encoded(0, A, ek_len, f"{tag} export fresh ek")
        b.add(apdu(0x31, 0, 1, s16(A, ek_len, B, 0, 32), le=True),
              s16(ct_len, ct_len, 32) + OK, f"{tag} encapsulate ek bytes into AES key")
        b.add(apdu(0x32, 1, 0, s16(B, C), le=True), s16(32) + OK,
              f"{tag} decapsulate AES-key ciphertext")
        b.add(apdu(0x31, 0, 0, s16(A, ek_len - 1, B, C), le=True), crypto(ILLEGAL_VALUE),
              f"{tag} encapsulate rejects short ek")
        b.add(apdu(0x23, 0, 2), OK, f"{tag} generateKeyPair into seed private key")
        b.add(apdu(0x31, 1, 0, s16(0, 0, B, C), le=True), s16(ct_len, ct_len, 32) + OK,
              f"{tag} encapsulate to seed-pair public key")
        b.add(apdu(0x32, 2, 0, s16(B, C + 32), le=True), s16(32) + OK,
              f"{tag} decapsulate with seed key under MODE_EXPAND")
        b.compare(C, C + 32, 32, True, f"{tag} seed-key secrets agree")
        b.add(apdu(0x28, 0, 1), OK, f"{tag} KeyPair(pub, priv).genKeyPair")
        b.add(apdu(0x31, 1, 0, s16(0, 0, B, C), le=True), s16(ct_len, ct_len, 32) + OK,
              f"{tag} encapsulate after KeyPair.genKeyPair")
        b.add(apdu(0x32, 1, 0, s16(B, C + 32), le=True), s16(32) + OK,
              f"{tag} decapsulate after KeyPair.genKeyPair")
        b.compare(C, C + 32, 32, True, f"{tag} KeyPair secrets agree")
        # API error paths.
        b.set_encoded(0, A, ek_len - 1, f"{tag} setEncoded wrong length",
                      crypto(ILLEGAL_VALUE))
        b.add(apdu(0x27, 1), OK, f"{tag} clearKey")
        b.info(1, False, True, number, dk_len, name, True, f"{tag} cleared key info")
        b.add(apdu(0x22, 1, 0, s16(A), le=True), crypto(UNINITIALIZED_KEY),
              f"{tag} getEncoded uninitialized")
        b.add(apdu(0x32, 1, 0, s16(B, C), le=True), crypto(UNINITIALIZED_KEY),
              f"{tag} decapsulate uninitialized key")
        b.build(1, name, ATTR_PUBLIC | ATTR_SEED, f"{tag} buildKey seed public",
                crypto(ILLEGAL_VALUE))
        b.add(apdu(0x30, data=s16(ALG_ML_KEM, name, MODE_ENC | MODE_EXPAND), le=True),
              crypto(ILLEGAL_VALUE), f"{tag} KEM MODE_EXPAND without decapsulation")
        b.add(apdu(0x60), OK, f"{tag} release objects")
    # FW-25 positive control: a TRANSIENT_DESELECT (memory type 2) PQC key is
    # usable while its applet is selected.
    ATTR_MEMORY_TRANSIENT_DESELECT = 0x0002
    number = 512
    name = NAME[number]
    dk_len = KEM_SIZES[number][1]
    case = by_kind[("mlkem-decaps", number)][0]
    tag = "ML-KEM-512 TRANSIENT_DESELECT"
    b.build(2, name, ATTR_PRIVATE | ATTR_MEMORY_TRANSIENT_DESELECT,
            f"{tag} buildKey private expanded")
    b.add(apdu(0x30, data=s16(ALG_ML_KEM, name, MODE_DEC), le=True), b"\x02" + OK,
          f"{tag} KEM.getInstance decapsulation")
    b.write(A, bytes.fromhex(case["dk"]), tag)
    b.set_encoded(2, A, dk_len, f"{tag} setEncoded dk")
    b.write(B, bytes.fromhex(case["c"]), tag)
    b.add(apdu(0x32, 2, 0, s16(B, C), le=True), s16(32) + OK, f"{tag} decapsulate")
    b.read_is(C, bytes.fromhex(case["k"]), f"{tag} shared secret matches ACVP")
    b.add(apdu(0x60), OK, f"{tag} release objects")
    # Seed expansion with every key transient (seed CLEAR_ON_DESELECT, targets
    # CLEAR_ON_RESET and CLEAR_ON_DESELECT): the keygen KAT must still hold.
    # All three slots are rebuilt with the same parameter set (a mismatched set
    # is refused with ILLEGAL_VALUE).
    ek_len = KEM_SIZES[number][0]
    case = by_kind[("mlkem-keygen", number)][0]
    tag = "ML-KEM-512 transient seed expansion"
    b.build(0, name, ATTR_PUBLIC | 0x0001, f"{tag} buildKey public CLEAR_ON_RESET")
    b.build(1, name, ATTR_PRIVATE | ATTR_MEMORY_TRANSIENT_DESELECT,
            f"{tag} buildKey private CLEAR_ON_DESELECT")
    b.build(2, name, ATTR_PRIVATE | ATTR_SEED | ATTR_MEMORY_TRANSIENT_DESELECT,
            f"{tag} buildKey seed CLEAR_ON_DESELECT")
    b.write(A, bytes.fromhex(case["d"] + case["z"]), tag)
    b.set_encoded(2, A, 64, f"{tag} setEncoded seed")
    b.add(apdu(0x24, 2, 0, bytes((0, 1))), OK, f"{tag} expand seed")
    b.get_encoded(0, A, ek_len, f"{tag} getEncoded ek")
    b.hash_is(A, bytes.fromhex(case["ek"]), f"{tag} ek matches ACVP")
    b.get_encoded(1, B, dk_len, f"{tag} getEncoded dk")
    b.hash_is(B, bytes.fromhex(case["dk"]), f"{tag} dk matches ACVP")
    b.add(apdu(0x60), OK, f"{tag} release objects")


def dsa_vectors(b: Builder, data: dict) -> None:
    by_kind = {}
    for group in data["groups"]:
        key = (group["kind"], group["set"], group.get("signatureInterface"),
               group.get("externalMu"))
        by_kind.setdefault(key, []).extend(group["cases"])
    for number in (44, 65, 87):
        name = NAME[number]
        pk_len, sk_len, sig_len = DSA_SIZES[number]
        tag = f"ML-DSA-{number}"
        b.add(apdu(0x29, data=s16(name), le=True), s16(name) + OK,
              f"{tag} NamedParameterSpec.getInstance")
        b.build(0, name, ATTR_PUBLIC, f"{tag} buildKey public")
        b.build(1, name, ATTR_PRIVATE, f"{tag} buildKey private expanded")
        b.build(2, name, ATTR_PRIVATE | ATTR_SEED, f"{tag} buildKey private seed")
        # KeyGen KAT: xi -> pk, sk (FIPS 204 Algorithm 6).
        keygen = by_kind[("mldsa-keygen", number, None, None)]
        for case in keygen:
            label = f"{tag} keygen tc{case['tcId']}"
            b.write(A, bytes.fromhex(case["seed"]), label)
            b.set_encoded(2, A, 32, f"{label} setEncoded seed")
            b.add(apdu(0x24, 2, 0, bytes((0, 1))), OK, f"{label} expand seed")
            b.get_encoded(0, A, pk_len, f"{label} getEncoded pk")
            b.hash_is(A, bytes.fromhex(case["pk"]), f"{label} pk matches ACVP")
            b.get_encoded(1, B, sk_len, f"{label} getEncoded sk")
            b.hash_is(B, bytes.fromhex(case["sk"]), f"{label} sk matches ACVP")
        b.info(0, True, False, number, pk_len, name, False, f"{tag} public key info")
        b.info(1, True, False, number, sk_len, name, True, f"{tag} private key info")
        # SigVer KAT: pure ML-DSA with context, and external mu.
        for interface, mu, cipher in (("external", None, SIG_ML_DSA),
                                      ("internal", True, SIG_ML_DSA_MU)):
            for case in by_kind[("mldsa-sigver", number, interface, mu)]:
                label = f"{tag} sigver {interface} tc{case['tcId']}"
                message = bytes.fromhex(case["mu"] if mu else case["message"])
                context = bytes.fromhex(case.get("context", ""))
                assert C + len(message) <= D and D + len(context) <= 12288, label
                b.write(A, bytes.fromhex(case["pk"]), label)
                b.set_encoded(0, A, pk_len, f"{label} setEncoded pk")
                b.write(B, bytes.fromhex(case["signature"]), label)
                b.write(C, message, label)
                b.write(D, context, label)
                b.add(apdu(0x40, cipher, le=True), bytes((cipher,)) + OK,
                      f"{label} Signature.getInstance")
                if mu:
                    b.add(apdu(0x41, 0, MODE_VERIFY), OK, f"{label} init verify")
                else:
                    b.add(apdu(0x41, 0, MODE_VERIFY, s16(D, len(context))), OK,
                          f"{label} init verify with context")
                expected = bytes((1 if case["testPassed"] else 0,)) + OK
                b.add(apdu(0x43, data=s16(C, len(message), B, sig_len, 0), le=True),
                      expected, f"{label} verify")
                if not mu and len(message) > 7:
                    b.add(apdu(0x43, data=s16(C, len(message), B, sig_len, 7), le=True),
                          expected, f"{label} verify with update() chunks")
        # Hedged signing round trips with the keygen key (slots 0 / 1 / 2).
        case = keygen[0]
        b.write(A, bytes.fromhex(case["seed"]), f"{tag} reload")
        b.set_encoded(2, A, 32, f"{tag} reload seed")
        b.add(apdu(0x24, 2, 0, bytes((0, 1))), OK, f"{tag} reload expand")
        message = bytes(range(256)) * 3
        context = b"Java Card 3.2 PQC probe"
        b.write(C, message, f"{tag} message")
        b.write(D, context, f"{tag} context")
        for cipher, slot in ((SIG_ML_DSA, 1), (SIG_ML_DSA_SEED, 2)):
            label = f"{tag} sign cipher={cipher} slot={slot}"
            b.add(apdu(0x40, cipher, le=True), bytes((cipher,)) + OK,
                  f"{label} Signature.getInstance")
            b.add(apdu(0x41, slot, MODE_SIGN, s16(D, len(context))), OK, f"{label} init")
            b.add(apdu(0x42, data=s16(C, len(message), B, 100), le=True),
                  s16(sig_len, sig_len) + OK, f"{label} sign (update chunks)")
            b.add(apdu(0x41, 0, MODE_VERIFY, s16(D, len(context))), OK,
                  f"{label} init verify")
            b.add(apdu(0x43, data=s16(C, len(message), B, sig_len, 0), le=True),
                  b"\x01" + OK, f"{label} verify own signature")
            b.add(apdu(0x14, (B + 10) >> 8, (B + 10) & 0xFF), OK, f"{label} corrupt")
            b.add(apdu(0x43, data=s16(C, len(message), B, sig_len, 0), le=True),
                  b"\x00" + OK, f"{label} verify rejects corrupted signature")
            b.add(apdu(0x43, data=s16(C, len(message), B, sig_len - 1, 0), le=True),
                  b"\x00" + OK, f"{label} verify rejects short signature")
        # External mu: sign mu (random-looking bytes), verify, reject context.
        mu_value = hashlib.shake_256(b"mu" + bytes((number,))).digest(64)
        b.write(C, mu_value, f"{tag} mu")
        b.add(apdu(0x40, SIG_ML_DSA_MU, le=True), bytes((SIG_ML_DSA_MU,)) + OK,
              f"{tag} external-mu Signature.getInstance")
        b.add(apdu(0x41, 1, MODE_SIGN, s16(D, 1)), crypto(ILLEGAL_VALUE),
              f"{tag} external-mu init with context")
        b.add(apdu(0x41, 2, MODE_SIGN), crypto(ILLEGAL_USE),
              f"{tag} external-mu init with seed key (no EXPAND_SEED)")
        b.add(apdu(0x41, 1, MODE_SIGN), OK, f"{tag} external-mu init sign")
        b.add(apdu(0x42, data=s16(C, 64, B, 0), le=True), s16(sig_len, sig_len) + OK,
              f"{tag} external-mu sign")
        b.add(apdu(0x42, data=s16(C, 64, B, 10), le=True), crypto(ILLEGAL_USE),
              f"{tag} external-mu update")
        b.add(apdu(0x41, 0, MODE_VERIFY), OK, f"{tag} external-mu init verify")
        b.add(apdu(0x43, data=s16(C, 64, B, sig_len, 0), le=True), b"\x01" + OK,
              f"{tag} external-mu verify")
        b.add(apdu(0x40, SIG_ML_DSA, le=True), bytes((SIG_ML_DSA,)) + OK,
              f"{tag} plain Signature.getInstance")
        b.add(apdu(0x41, 2, MODE_SIGN), crypto(ILLEGAL_USE),
              f"{tag} plain init with seed key")
        b.add(apdu(0x41, 0, MODE_SIGN), crypto(ILLEGAL_VALUE),
              f"{tag} sign init with public key")
        # Secret-key import validation (tr inconsistent with the key).
        b.get_encoded(1, A, sk_len, f"{tag} export sk")
        b.add(apdu(0x14, 0, 70), OK, f"{tag} corrupt tr")
        b.set_encoded(1, A, sk_len, f"{tag} setEncoded rejects inconsistent sk",
                      crypto(ILLEGAL_VALUE))
        b.add(apdu(0x28, 0, 1), OK, f"{tag} KeyPair(pub, priv).genKeyPair")
        b.add(apdu(0x40, SIG_ML_DSA, le=True), bytes((SIG_ML_DSA,)) + OK,
              f"{tag} KeyPair Signature.getInstance")
        b.add(apdu(0x41, 1, MODE_SIGN), OK, f"{tag} KeyPair init sign")
        b.add(apdu(0x42, data=s16(C, 33, B, 0), le=True), s16(sig_len, sig_len) + OK,
              f"{tag} KeyPair sign")
        b.add(apdu(0x41, 0, MODE_VERIFY), OK, f"{tag} KeyPair init verify")
        b.add(apdu(0x43, data=s16(C, 33, B, sig_len, 0), le=True), b"\x01" + OK,
              f"{tag} KeyPair verify")
        b.add(apdu(0x60), OK, f"{tag} release objects")


def fndsa_vectors(b: Builder) -> None:
    data = json.loads(FNDSA_VECTORS.read_text())["sets"]
    b.add(apdu(0x45, le=True), s16(FN_NAME[512], FN_NAME[1024])
          + bytes((SIG_FN_DSA, SIG_FN_DSA_MU, TYPE_FN_DSA)) + OK,
          "FN-DSA FNDSAConsts values inlined into the probe")
    for number in (512, 1024):
        v = data[str(number)]
        name = FN_NAME[number]
        pk_len, sk_len, sig_len = FN_SIZES[number]
        pk, sk = bytes.fromhex(v["pk"]), bytes.fromhex(v["sk"])
        tag = f"FN-DSA-{number}"

        def info(slot, initialized, private, label):
            b.info(slot, initialized, False, number, sk_len if private else pk_len,
                   name, private, label, TYPE_FN_DSA)

        def sig_init(slot, mode, cipher, context=None, label="", expected=OK):
            b.add(apdu(0x40, cipher, le=True), bytes((cipher,)) + OK,
                  f"{label} Signature.getInstance")
            data_ = b"" if context is None else s16(D, context)
            b.add(apdu(0x41, slot, mode, data_), expected, f"{label} init")

        def verify(msg_len, sig_off, expect, label, chunk=0, sig_length=sig_len):
            b.add(apdu(0x43, data=s16(C, msg_len, sig_off, sig_length, chunk), le=True),
                  bytes((1 if expect else 0,)) + OK, label)

        b.add(apdu(0x29, data=s16(name), le=True), s16(name) + OK,
              f"{tag} NamedParameterSpec.getInstance")
        b.build(0, name, ATTR_PUBLIC, f"{tag} buildKey public")
        b.build(1, name, ATTR_PRIVATE, f"{tag} buildKey private")
        b.build(2, name, ATTR_PRIVATE | ATTR_SEED, f"{tag} buildKey seed rejected",
                crypto(ILLEGAL_VALUE))
        info(0, False, False, f"{tag} public key info (empty)")
        info(1, False, True, f"{tag} private key info (empty)")
        # Import validation: length, header, coefficient range (pk); the
        # 1281-byte sk without the hashed key is not accepted.
        b.write(A, pk, f"{tag} pk")
        b.write(B, sk, f"{tag} sk")
        b.set_encoded(0, A, pk_len - 1, f"{tag} setEncoded short pk", crypto(ILLEGAL_VALUE))
        b.set_encoded(1, B, sk_len - 64, f"{tag} setEncoded sk without hvk",
                      crypto(ILLEGAL_VALUE))
        b.add(apdu(0x14, 0, A), OK, f"{tag} corrupt pk header")
        b.set_encoded(0, A, pk_len, f"{tag} setEncoded rejects pk header", crypto(ILLEGAL_VALUE))
        b.write(A, pk[:1] + b"\xff\xff" + pk[3:16], f"{tag} pk coefficient >= q")
        b.set_encoded(0, A, pk_len, f"{tag} setEncoded rejects coefficient >= q",
                      crypto(ILLEGAL_VALUE))
        b.add(apdu(0x14, B >> 8, B & 0xFF), OK, f"{tag} corrupt sk header")
        b.set_encoded(1, B, sk_len, f"{tag} setEncoded rejects sk header", crypto(ILLEGAL_VALUE))
        info(1, False, True, f"{tag} rejected import leaves key empty")
        b.write(A, pk[:16], f"{tag} restore pk")
        b.add(apdu(0x14, B >> 8, B & 0xFF), OK, f"{tag} restore sk header")
        b.set_encoded(0, A, pk_len, f"{tag} setEncoded pk")
        b.set_encoded(1, B, sk_len, f"{tag} setEncoded sk")
        info(0, True, False, f"{tag} public key info")
        info(1, True, True, f"{tag} private key info")
        b.get_encoded(0, C, pk_len, f"{tag} getEncoded pk")
        b.hash_is(C, pk, f"{tag} pk round trip")
        b.get_encoded(1, C, sk_len, f"{tag} getEncoded sk")
        b.hash_is(C, sk, f"{tag} sk round trip")
        # Known answers: reference signatures verify (context 0/1/255 bytes,
        # streamed update() chunks, external mu); corruption is rejected.
        for i, c in enumerate(v["cases"]):
            ctx, msg = bytes.fromhex(c["context"]), bytes.fromhex(c["message"])
            label = f"{tag} reference sig ctx={len(ctx)} msg={len(msg)}"
            b.write(B, bytes.fromhex(c["signature"]), label)
            b.write(C, msg, label)
            b.write(D, ctx, label)
            sig_init(0, MODE_VERIFY, SIG_FN_DSA, len(ctx) if ctx else None, label)
            verify(len(msg), B, True, f"{label} verify")
            if len(msg) > 7:
                verify(len(msg), B, True, f"{label} verify with update() chunks", 7)
            b.add(apdu(0x14, (B + 50) >> 8, (B + 50) & 0xFF), OK, f"{label} corrupt")
            verify(len(msg), B, False, f"{label} verify rejects corrupted signature")
            verify(len(msg), B, False, f"{label} verify rejects short signature",
                   sig_length=sig_len - 1)
            # The same signature as external mu ties streamed mu to the reference.
            b.add(apdu(0x14, (B + 50) >> 8, (B + 50) & 0xFF), OK, f"{label} restore")
            b.write(C, bytes.fromhex(c["mu"]), f"{label} mu")
            sig_init(0, MODE_VERIFY, SIG_FN_DSA_MU, None, f"{label} external mu")
            verify(64, B, True, f"{label} external-mu verify")
        e = v["external_mu"]
        b.write(B, bytes.fromhex(e["signature"]), f"{tag} reference external-mu sig")
        b.write(C, bytes.fromhex(e["mu"]), f"{tag} reference external mu")
        sig_init(0, MODE_VERIFY, SIG_FN_DSA_MU, None, f"{tag} reference external mu")
        verify(64, B, True, f"{tag} reference external-mu verify")
        # Hedged signing round trips (context 255 with update() chunks, none,
        # external mu).
        message = bytes(range(256)) + bytes(44)
        context = bytes((i * 7) & 0xFF for i in range(255))
        b.write(C, message, f"{tag} message")
        b.write(D, context, f"{tag} context")
        label = f"{tag} sign ctx=255"
        sig_init(1, MODE_SIGN, SIG_FN_DSA, 255, label)
        b.add(apdu(0x42, data=s16(C, len(message), B, 100), le=True),
              s16(sig_len, sig_len) + OK, f"{label} sign (update chunks)")
        sig_init(0, MODE_VERIFY, SIG_FN_DSA, 255, f"{label} verify")
        verify(len(message), B, True, f"{label} verify own signature")
        sig_init(0, MODE_VERIFY, SIG_FN_DSA, None, f"{label} verify without context")
        verify(len(message), B, False, f"{label} verify rejects missing context")
        label = f"{tag} sign no context"
        sig_init(1, MODE_SIGN, SIG_FN_DSA, None, label)
        b.add(apdu(0x42, data=s16(C, 33, B, 0), le=True), s16(sig_len, sig_len) + OK,
              f"{label} sign")
        sig_init(0, MODE_VERIFY, SIG_FN_DSA, None, f"{label} verify")
        verify(33, B, True, f"{label} verify own signature")
        label = f"{tag} sign external mu"
        sig_init(1, MODE_SIGN, SIG_FN_DSA_MU, None, label)
        b.add(apdu(0x42, data=s16(C, 64, B, 0), le=True), s16(sig_len, sig_len) + OK,
              f"{label} sign")
        b.add(apdu(0x42, data=s16(C, 64, B, 10), le=True), crypto(ILLEGAL_USE),
              f"{label} update rejected")
        sig_init(0, MODE_VERIFY, SIG_FN_DSA_MU, None, f"{label} verify")
        verify(64, B, True, f"{label} verify own signature")
        # Error paths.
        sig_init(1, MODE_SIGN, SIG_FN_DSA_MU, 1, f"{tag} external mu with context",
                 expected=crypto(ILLEGAL_VALUE))
        # D + 256 is the end of BUF, so only the 255-byte limit can refuse it.
        sig_init(1, MODE_SIGN, SIG_FN_DSA, 256, f"{tag} context of 256 bytes",
                 expected=crypto(ILLEGAL_VALUE))
        sig_init(0, MODE_SIGN, SIG_FN_DSA, None, f"{tag} sign init with public key",
                 expected=crypto(ILLEGAL_VALUE))
        sig_init(1, MODE_SIGN, SIG_ML_DSA, None, f"{tag} key with ML-DSA cipher",
                 expected=crypto(ILLEGAL_VALUE))
        b.build(2, NAME[44], ATTR_PRIVATE, f"{tag} ML-DSA-44 key for cipher mismatch")
        sig_init(2, MODE_SIGN, SIG_FN_DSA, None, f"{tag} ML-DSA key with FN-DSA cipher",
                 expected=crypto(ILLEGAL_VALUE))
        b.add(apdu(0x24, 1, 0, bytes((0, 0xFF))), crypto(ILLEGAL_VALUE),
              f"{tag} seed expansion refused")
        # Fresh keys from PQCKeyFactory and KeyPair.
        for ins, what in ((0x23, "PQCKeyFactory.generateKeyPair"),
                          (0x28, "KeyPair(pub, priv).genKeyPair")):
            label = f"{tag} {what}"
            b.add(apdu(ins, 0, 1), OK, label)
            info(0, True, False, f"{label} public key info")
            info(1, True, True, f"{label} private key info")
            sig_init(1, MODE_SIGN, SIG_FN_DSA, None, f"{label} sign")
            b.add(apdu(0x42, data=s16(C, 33, B, 0), le=True), s16(sig_len, sig_len) + OK,
                  f"{label} sign")
            sig_init(0, MODE_VERIFY, SIG_FN_DSA, None, f"{label} verify")
            verify(33, B, True, f"{label} verify own signature")
        b.get_encoded(1, A, sk_len, f"{tag} export generated sk")
        b.get_encoded(0, B + sk_len, pk_len, f"{tag} export generated pk")
        b.add(apdu(0x27, 1), OK, f"{tag} clearKey")
        info(1, False, True, f"{tag} cleared key info")
        b.add(apdu(0x22, 1, 0, s16(A), le=True), crypto(UNINITIALIZED_KEY),
              f"{tag} getEncoded uninitialized")
        sig_init(1, MODE_SIGN, SIG_FN_DSA, None, f"{tag} sign init uninitialized",
                 expected=crypto(UNINITIALIZED_KEY))
        b.add(apdu(0x60), OK, f"{tag} release objects")


def vectors(kem: bool = True, dsa: bool = True,
            fndsa: bool = True) -> list[tuple[bytes, bytes, str]]:
    data = json.loads(VECTORS.read_text())
    b = Builder()
    b.add(apdu(0x30, data=s16(ALG_DHKEM, NAME[512], MODE_ENC), le=True),
          crypto(NO_SUCH_ALGORITHM), "KEM.getInstance ALG_DHKEM unsupported")
    b.add(apdu(0x29, data=s16(0x0103), le=True), crypto(NO_SUCH_ALGORITHM),
          "NamedParameterSpec.getInstance X25519 unsupported")
    # G28: abort nulls a PQC key built in the transaction and its
    # NamedParameterSpec (0x80 = params were stored; no survivor bits).
    b.add(apdu(0x61, data=s16(NAME[512], ATTR_PUBLIC), le=True), b"\x80" + OK,
          "abort nulls buildKey key and its params")
    if kem:
        kem_vectors(b, data)
    if dsa:
        dsa_vectors(b, data)
    if fndsa:
        fndsa_vectors(b)
    return b.cases


if __name__ == "__main__":
    cases = vectors()
    print(f"{len(cases)} cases")
