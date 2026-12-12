#!/usr/bin/env python3
"""Run digest, RSA key-storage, and RSA cipher vectors through the PC VM."""

from __future__ import annotations

import argparse
import hashlib
import math
import random
import re
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parents[2]
APPLET_AID = "A00000015100020101"


def wycheproof_vectors() -> list[tuple[bytes, bytes, str]]:
    """Pinned Wycheproof P-256 ECDH (DH_PLAIN, option 8) and ECDSA SHA-256
    verify (operation 12) cases. Invalid ECDH cases must raise ILLEGAL_VALUE;
    the one "acceptable" ECDH case is skipped (either outcome is allowed)."""
    sys.path.insert(0, str(ROOT / "tests/integration"))
    from fixture_paths import fixture_path
    import json
    data = json.loads(Path(fixture_path("wycheproof.p256-subset", ROOT)).read_text())
    vectors = []
    for case in data["ecdh_secp256r1_ecpoint"]:
        if case["result"] == "acceptable":
            continue
        scalar = int(case["private"], 16).to_bytes(32, "big")
        body = b"\x08" + scalar + bytes.fromhex(case["public"])
        expected = bytes.fromhex(case["shared"]) if case["result"] == "valid" else b"\x01"
        vectors.append((bytes((0x80, 0x18, 3, 0, len(body))) + body + b"\x00",
                        expected + b"\x90\x00",
                        f"Wycheproof ECDH tcId={case['tcId']} {case['result']}"))
    for case in data["ecdsa_secp256r1_sha256"]:
        message = bytes.fromhex(case["msg"])
        body = bytes.fromhex(case["public"]) + bytes((len(message),)) + message + \
            bytes.fromhex(case["sig"])
        expected = b"\x01" if case["result"] == "valid" else b"\x00"
        vectors.append((bytes((0x80, 0x17, 33, 12, len(body))) + body + b"\x00",
                        expected + b"\x90\x00",
                        f"Wycheproof ECDSA tcId={case['tcId']} {case['result']}"))
    return vectors


# Probe INS 0x36: drop the retained Wycheproof keys and request object deletion.
WYCHEPROOF_CLEANUP = (bytes((0x80, 0x36, 0, 0, 0)), b"\x01\x90\x00")


def wycheproof_large_curve_vectors() -> list[tuple[bytes, bytes, str]]:
    """Pinned Wycheproof P-384/P-521 ECDH (option 9) and ECDSA (SHA-384/512)
    cases. ECDSA sets the retained W once per group (operation 13), then
    verifies with it (operation 14)."""
    sys.path.insert(0, str(ROOT / "tests/integration"))
    from fixture_paths import fixture_path
    import json
    data = json.loads(Path(fixture_path("wycheproof.p384-p521-subset", ROOT)).read_text())
    vectors = []
    for selector, curve, digest, algorithm, size in (
        (1, "secp384r1", "sha384", 34, 48), (2, "secp521r1", "sha512", 38, 66),
    ):
        for case in data[f"ecdh_{curve}_ecpoint"]:
            if case["result"] == "acceptable":
                continue
            body = bytes((9, selector)) + int(case["private"], 16).to_bytes(size, "big") + \
                bytes.fromhex(case["public"])
            expected = bytes.fromhex(case["shared"]) if case["result"] == "valid" else b"\x01"
            vectors.append((bytes((0x80, 0x18, 3, 0, len(body))) + body + b"\x00",
                            expected + b"\x90\x00",
                            f"Wycheproof ECDH {curve} tcId={case['tcId']} {case['result']}"))
        for index, group in enumerate(data[f"ecdsa_{curve}_{digest}"]):
            body = bytes((selector,)) + bytes.fromhex(group["public"])
            vectors.append((bytes((0x80, 0x17, algorithm, 13, len(body))) + body + b"\x00",
                            b"\x01\x90\x00", f"Wycheproof ECDSA {curve} group {index} set W"))
            for case in group["tests"]:
                message = bytes.fromhex(case["msg"])
                body = bytes((selector, len(message))) + message + bytes.fromhex(case["sig"])
                expected = b"\x01" if case["result"] == "valid" else b"\x00"
                vectors.append((bytes((0x80, 0x17, algorithm, 14, len(body))) + body + b"\x00",
                                expected + b"\x90\x00",
                                f"Wycheproof ECDSA {curve} tcId={case['tcId']} {case['result']}"))
    vectors.append(WYCHEPROOF_CLEANUP + ("Wycheproof cleanup after P-384/P-521",))
    return vectors


def wycheproof_rsa_signature_vectors() -> list[tuple[bytes, bytes, str]]:
    """Pinned Wycheproof RSA PKCS#1 v1.5 (algorithm 40) and PSS with a 32-byte
    salt (algorithm 44) SHA-256 signatures, 2048 and 3072 bits (probe INS 0x35,
    extended APDUs). Each key group first sets the retained public key;
    "acceptable" cases are skipped."""
    sys.path.insert(0, str(ROOT / "tests/integration"))
    from fixture_paths import fixture_path
    import json
    sig = json.loads(Path(fixture_path("wycheproof.rsa-sig-subset", ROOT)).read_text())
    pss = json.loads(Path(fixture_path("wycheproof.rsa-pss-subset", ROOT)).read_text())

    def extended(algorithm: int, p2: int, body: bytes) -> bytes:
        header = bytes((0x80, 0x35, algorithm, p2, 0))
        if not body:  # extended case 2: no Lc field
            return header + b"\x00\x00"
        return header + len(body).to_bytes(2, "big") + body + b"\x00\x00"

    vectors = []
    for data, kind, algorithm in (
        (sig, "rsa_signature_2048_sha256", 40), (sig, "rsa_signature_3072_sha256", 40),
        (pss, "rsa_pss_2048_sha256_mgf1_32", 44), (pss, "rsa_pss_3072_sha256_mgf1_32", 44),
    ):
        for index, group in enumerate(data[kind]):
            exponent = bytes.fromhex(group["publicExponent"]).lstrip(b"\x00")
            modulus = bytes.fromhex(group["modulus"]).lstrip(b"\x00")
            vectors.append((extended(algorithm, 0, bytes((len(exponent),)) + exponent + modulus),
                            b"\x01\x90\x00", f"Wycheproof {kind} group {index} set key"))
            for case in group["tests"]:
                if case["result"] == "acceptable":
                    continue
                message, signature = bytes.fromhex(case["msg"]), bytes.fromhex(case["sig"])
                body = len(message).to_bytes(2, "big") + message + signature
                expected = b"\x01" if case["result"] == "valid" else b"\x00"
                vectors.append((extended(algorithm, 1, body), expected + b"\x90\x00",
                                f"Wycheproof {kind} tcId={case['tcId']} {case['result']}"))
    dec = json.loads(Path(fixture_path("wycheproof.rsa-dec-subset", ROOT)).read_text())
    # OAEP uses SHA-1/MGF1-SHA-1 with an empty label (Cipher takes no label).
    # An invalid case must throw CryptoException (probe answer 0xCE).
    for kind, algorithm in (("rsa_oaep_2048_sha1_mgf1sha1", 15), ("rsa_pkcs1_2048", 10),
                            ("rsa_pkcs1_3072", 10)):
        for index, group in enumerate(dec[kind]):
            modulus = bytes.fromhex(group["modulus"]).lstrip(b"\x00")
            exponent = bytes.fromhex(group["privateExponent"])
            exponent = exponent.rjust(len(modulus), b"\x00")[-len(modulus):]
            vectors.append((extended(algorithm, 2, len(modulus).to_bytes(2, "big") + modulus + exponent),
                            b"\x01\x90\x00", f"Wycheproof {kind} group {index} set private key"))
            for case in group["tests"]:
                if case["result"] == "acceptable" or case["label"]:
                    continue
                ciphertext = bytes.fromhex(case["ct"])
                expected = bytes.fromhex(case["msg"]) if case["result"] == "valid" else b"\xce"
                vectors.append((extended(algorithm, 3, ciphertext), expected + b"\x90\x00",
                                f"Wycheproof {kind} tcId={case['tcId']} {case['result']}"))
    vectors.append(WYCHEPROOF_CLEANUP + ("Wycheproof cleanup after RSA",))
    return vectors


def ecdh_peer_negatives_large_curves() -> list[tuple[bytes, bytes, str]]:
    """The P-256 peer-point classes on built-in P-384 and P-521 (probe options 6/7)."""
    results = []
    for option, name, curve, p in (
        (6, "P-384", ec.SECP384R1(), 2**384 - 2**128 - 2**96 + 2**32 - 1),
        (7, "P-521", ec.SECP521R1(), 2**521 - 1),
    ):
        generator = ec.derive_private_key(1, curve).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        size = (len(generator) - 1) // 2
        x = generator[1:1 + size]
        off_curve = bytearray(generator)
        off_curve[-1] ^= 1
        wrong_parity = 0x07 if generator[-1] & 1 == 0 else 0x06
        for peer, expected, label in (
            (generator, x, "accepts the generator as peer (control)"),
            (bytes(off_curve), b"\x01", "rejects an off-curve point"),
            (b"\x00", b"\x01", "rejects the point at infinity"),
            (generator[:-1], b"\x01", "rejects a truncated point"),
            (b"\x05" + generator[1:], b"\x01", "rejects an unknown encoding tag"),
            (b"\x04" + p.to_bytes(size, "big") + generator[1 + size:], b"\x01",
             "rejects x equal to p"),
            (bytes((wrong_parity,)) + generator[1:], b"\x01",
             "rejects a hybrid point with the wrong Y parity"),
            (b"\x04" + bytes(2 * size), b"\x01", "rejects (0, 0)"),
        ):
            data = bytes((option,)) + peer
            results.append((bytes((0x80, 0x18, 3, 0, len(data))) + data + b"\x00",
                            expected + b"\x90\x00", f"EC DH {name} peer {label}"))
    return results


def ecdsa_signature_negatives() -> list[tuple[bytes, bytes, str]]:
    """Malformed and out-of-range signatures (Wycheproof ECDSA classes) on
    P-256 (probe op 9), built-in P-384 (op 10) and P-521 (op 11)."""
    vectors = []
    for operation, algorithm, curve, digest, n in (
        (9, 33, ec.SECP256R1(), hashes.SHA256(), int(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)),
        (10, 34, ec.SECP384R1(), hashes.SHA384(), int(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
            "581a0db248b0a77aecec196accc52973", 16)),
        (11, 38, ec.SECP521R1(), hashes.SHA512(), int(
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)),
    ):
        vectors.extend(ecdsa_curve_negatives(operation, algorithm, curve, digest, n))
    return vectors


def ecdsa_curve_negatives(operation, algorithm, curve, digest, n):
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature)
    message = b"ECDSA negative"
    valid = ec.derive_private_key(1, curve).sign(message, ec.ECDSA(digest))
    r, s = decode_dss_signature(valid)
    cases = (
        (valid, 1, "accepts a valid signature (control)"),
        (encode_dss_signature(r, (s + 1) % n), 0, "rejects a modified s"),
        (encode_dss_signature(0, s), 0, "rejects r = 0"),
        (encode_dss_signature(r, 0), 0, "rejects s = 0"),
        (encode_dss_signature(n, s), 0, "rejects r = n"),
        (encode_dss_signature(r, n), 0, "rejects s = n"),
        (encode_dss_signature(r + n, s), 0, "rejects r + n"),
        (valid[:-1], 0, "rejects a truncated DER signature"),
        (valid + b"\x00", 0, "rejects trailing bytes"),
        (b"\x31" + valid[1:], 0, "rejects a wrong SEQUENCE tag"),
        (b"", 0, "rejects an empty signature"),
    )
    vectors = []
    curve_label = "" if operation == 9 else f" {curve.name}"
    for signature, result, label in cases:
        data = bytes((len(message),)) + message + signature
        apdu = bytes((0x80, 0x17, algorithm, operation, len(data))) + data + b"\x00"
        vectors.append((apdu, bytes((result,)) + b"\x90\x00",
                        f"ECDSA algorithm={algorithm}{curve_label} SHA-{digest.digest_size * 8} verify {label}"))
    return vectors


def rsa_padding_negatives(rsa) -> list[tuple[bytes, bytes, str]]:
    """Malformed PKCS#1 v1.5 and OAEP decryption blocks (Wycheproof RSA
    decryption classes). Every failure must be ILLEGAL_USE (CE 05)."""
    n, d, e = rsa
    k = 64

    def mgf1(seed: bytes, length: int) -> bytes:
        out = b""
        for counter in range((length + 19) // 20):
            out += hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()
        return out[:length]

    def oaep(message: bytes, label_hash: bytes, delimiter: int = 1) -> bytes:
        db = label_hash + bytes(k - len(message) - 42) + bytes((delimiter,)) + message
        seed = bytes(range(1, 21))
        masked_db = bytes(x ^ y for x, y in zip(db, mgf1(seed, len(db))))
        masked_seed = bytes(x ^ y for x, y in zip(seed, mgf1(masked_db, 20)))
        return b"\x00" + masked_seed + masked_db

    def pkcs1(message: bytes, ps: int, block_type: int = 2) -> bytes:
        pad = bytes(range(1, ps + 1))
        return b"\x00" + bytes((block_type,)) + pad + b"\x00" + message + \
            b"\x5a" * (k - 3 - ps - len(message))

    message = b"JCVM RSA"
    empty_hash = hashlib.sha1(b"").digest()
    bad = b"\xce\x05"
    blocks = (
        (10, b"\x00\x02" + bytes(range(1, 62)) + b"\x00", b"",
         "PKCS1 accepts an empty message (control)"),
        (10, b"\x00\x02" + bytes(range(1, 9)) + b"\x00" + bytes(range(53)), bytes(range(53)),
         "PKCS1 accepts the minimum 8-byte padding (control)"),
        (10, pkcs1(message, 7), bad, "PKCS1 rejects 7-byte padding"),
        (10, pkcs1(message, 8, block_type=1), bad, "PKCS1 rejects block type 1"),
        (10, b"\x01" + pkcs1(message, 8)[1:], bad, "PKCS1 rejects a nonzero first byte"),
        (10, b"\x00\x02" + bytes(range(1, 63)), bad, "PKCS1 rejects a missing separator"),
        (15, oaep(message, empty_hash), message, "OAEP accepts a valid block (control)"),
        (15, oaep(message, hashlib.sha1(b"label").digest()), bad,
         "OAEP rejects a label-hash mismatch"),
        (15, oaep(message, empty_hash, delimiter=2), bad, "OAEP rejects a wrong delimiter"),
        (15, b"\x01" + oaep(message, empty_hash)[1:], bad, "OAEP rejects a nonzero first byte"),
    )
    vectors = []
    for algorithm, block, expected, label in blocks:
        assert len(block) == k, label
        ciphertext = pow(int.from_bytes(block, "big"), e, n).to_bytes(k, "big")
        data = n.to_bytes(k, "big") + e.to_bytes(3, "big") + d.to_bytes(k, "big") + ciphertext
        vectors.append((bytes((0x80, 0x14, algorithm, 1, len(data))) + data + b"\x00",
                        expected + b"\x90\x00", f"RSA decrypt {label}"))
    return vectors


def ec_cofactor_vectors() -> list[tuple[bytes, bytes, str]]:
    cases = []
    message = b"ECDSA cofactor"
    for algorithm, name in ((33, "SHA-256"), (34, "SHA-384")):
        for operation, response, label in (
                (6, b"\x01", "omitted K leaves both keys initialized and permits sign/verify"),
                (7, b"\x11\x01", "inconsistent private K rejects sign init"),
                (8, b"\x12\x01", "inconsistent public K rejects verify init")):
            apdu = bytes((0x80, 0x17, algorithm, operation, len(message)))
            cases.append((apdu + message + b"\x00", response + b"\x90\x00",
                          f"ECDSA algorithm={algorithm} {name} cofactor: {label}"))

    public = ec.derive_private_key(1, ec.SECP256R1()).public_key()
    generator_x = public.public_numbers().x.to_bytes(32, "big")
    hashed_x = hashlib.sha1(generator_x).digest()
    for algorithm, name, secret, requires_k in (
            (1, "DH", hashed_x, False), (2, "DHC", hashed_x, True),
            (3, "DH plain", generator_x, False), (4, "DHC plain", generator_x, True)):
        for option, response, label in (
                (0, secret, "accepts K=1"),
                (1, b"\x02" if requires_k else secret, "handles omitted K"),
                (2, b"\x01", "rejects inconsistent K at init"),
                (5, b"\x01", "rejects inconsistent K after init")):
            apdu = bytes((0x80, 0x18, algorithm, option, 0))
            cases.append((apdu, response + b"\x90\x00",
                          f"EC key agreement {name} cofactor: {label}"))

    for option, cofactor in ((3, 0), (4, -1)):
        apdu = bytes((0x80, 0x18, 1, option, 0))
        cases.append((apdu, b"\x01\x90\x00",
                      f"EC key agreement cofactor: setK rejects explicit {cofactor}"))
    return cases


def vectors() -> list[tuple[bytes, bytes, str]]:
    algorithms = {
        1: hashlib.sha1,
        4: hashlib.sha256,
        5: hashlib.sha384,
        6: hashlib.sha512,
        7: hashlib.sha224,
    }
    messages = (b"abc", bytes(range(128)))
    results = []
    for algorithm, digest in algorithms.items():
        for message in messages:
            command = bytes((0x80, 0x12, algorithm, 0, len(message)))
            command += message + b"\x00"
            results.append((command, digest(message).digest() + b"\x90\x00",
                            f"SHA algorithm={algorithm} bytes={len(message)}"))
    for selector in range(5):
        command = bytes((0x80, 0x13, selector, 0, 0))
        results.append((command, b"\x01\x90\x00", f"RSA key builder selector={selector}"))
    for selector in range(3):
        command = bytes((0x80, 0x16, selector, 0, 0))
        results.append((command, b"\x01\x90\x00",
                        f"EC prime-field private key selector={selector}"))
    for algorithm in (17, 37, 33, 34, 38):
        # The 80-byte ECDSA case grows Signature's initial 64-byte workspace.
        message = bytes(range(80)) if algorithm == 17 else b"ecdsa test"
        command = bytes((0x80, 0x17, algorithm, 0, len(message))) + message + b"\x00"
        results.append((command, b"\x01\x90\x00",
                        f"ECDSA algorithm={algorithm} sign/verify"))
    generator_x = bytes.fromhex(
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    )
    generator = bytes.fromhex(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    twice_generator = bytes.fromhex(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    )
    agreement_results = {
        1: hashlib.sha1(generator_x).digest(),
        2: hashlib.sha1(generator_x).digest(),
        3: generator_x,
        4: generator_x,
        5: twice_generator,
        6: generator,
    }
    for algorithm, expected in agreement_results.items():
        command = bytes((0x80, 0x18, algorithm, 0, 0))
        results.append((command, expected + b"\x90\x00",
                        f"EC key agreement algorithm={algorithm}"))
    results.append((bytes((0x80, 0x18, 1, 0, 1, 1, 0)),
                    hashlib.sha1(generator_x).digest() + b"\x90\x00",
                    "EC DH accepts a key without cofactor"))
    results.append((bytes((0x80, 0x18, 2, 0, 1, 1, 0)), b"\x02\x90\x00",
                    "EC DHC rejects an uninitialized cofactor"))
    # Peer-point negatives (Wycheproof ECDH classes) on P-256 with DH_PLAIN.
    p256 = bytes.fromhex(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
    off_curve = bytearray(generator)
    off_curve[-1] ^= 1
    peer_cases = (
        (generator, generator_x, "accepts the generator as peer (control)"),
        (bytes(off_curve), b"\x01", "rejects an off-curve point"),
        (b"\x00", b"\x01", "rejects the point at infinity"),
        (generator[:-1], b"\x01", "rejects a truncated point"),
        (b"\x05" + generator[1:], b"\x01", "rejects an unknown encoding tag"),
        (b"\x04" + p256 + generator[33:], b"\x01", "rejects x equal to p"),
        (b"\x06" + generator[1:], b"\x01", "rejects a hybrid point with the wrong Y parity"),
        (b"\x04" + bytes(64), b"\x01", "rejects (0, 0)"),
    )
    for peer, expected, label in peer_cases:
        data = b"\x01" + peer
        results.append((bytes((0x80, 0x18, 3, 0, len(data))) + data + b"\x00",
                        expected + b"\x90\x00", f"EC DH peer {label}"))
    results.extend(ecdh_peer_negatives_large_curves())
    results.extend(wycheproof_vectors())
    results.extend(wycheproof_large_curve_vectors())
    results.extend(wycheproof_rsa_signature_vectors())
    results.extend(ec_cofactor_vectors())
    results.extend(ecdsa_signature_negatives())
    for selector, bits in enumerate((192, 224, 256, 384, 521, 128, 160)):
        command = bytes((0x80, 0x19, selector, 0, 0))
        results.append((command, b"\x01\x90\x00",
                        f"EC KeyPair generation {bits}-bit sign/verify"))
    for selector, label in enumerate((
            "RSA 512-bit generation and signature",
            "RSA-CRT 512-bit generation, signature, and cipher",
            "RSA 1024-bit generation and signature",
            "RSA-CRT 1024-bit generation, signature, and cipher",
            "RSA 3072-bit generation and signature",
            "RSA-CRT 3072-bit generation and components",
            "RSA 4096-bit generation and signature",
            "RSA-CRT 4096-bit generation, signature, and cipher")):
        command = bytes((0x80, 0x1a, selector, 0, 0))
        results.append((command, b"\x01\x90\x00", label))
    for selector, label in enumerate(("RSA", "RSA-CRT")):
        results.append((bytes((0x80, 0x1a, selector, 1, 0)), b"\x01\x90\x00",
                        f"{label} existing-key generation with exponent 17"))
    for selector, expected, label in (
            (0, 0x11, "rejects EC public/private keys of different sizes"),
            (1, 0x11, "rejects RSA public/private keys of different sizes"),
            (2, 0x11, "rejects an RSA public key with an EC private key"),
            (3, 1, "wraps an initialized EC pair, usable before and after regeneration"),
            (4, 1, "accepts a CLEAR_ON_RESET EC private key"),
            (5, 0x11, "rejects a preset even RSA exponent"),
            (6, 0x11, "rejects a preset RSA exponent below 3"),
            (7, 0x11, "rejects a preset EC coefficient off the supported curve"),
            (8, 1, "honors and reads back a preset supported EC coefficient"),
            (9, 1, "regenerates new EC and RSA keys with the same domain and exponent")):
        results.append((bytes((0x80, 0x38, selector, 0, 0)), bytes((expected, 0x90, 0x00)),
                        f"{'existing-key KeyPair' if selector < 5 else 'KeyPair parameters'} {label}"))
    results.append((bytes((0x80, 0x39, 2, 0, 0)), b"\x01\x00\x90\x00",
                    "Signature buffering signs and verifies 16384 bytes in 1 KiB updates"))
    results.append((bytes((0x80, 0x39, 0, 0, 0)), b"\x01\x00\x90\x00",
                    "Signature buffering signs and verifies 32767 bytes in 1 KiB updates"))
    results.append((bytes((0x80, 0x39, 1, 0, 0)), b"\x72\x51\x90\x00",
                    "Signature buffering refuses 32768 bytes with CryptoException.ILLEGAL_USE and recovers"))
    for point, expected, label in (
            (twice_generator, 1, "honors a preloaded generator"),
            (b"\x04" + bytes(64), 0x11, "rejects an off-curve generator")):
        command = bytes((0x80, 0x31, 0, 0, len(point))) + point + b"\x00"
        results.append((command, bytes((expected, 0x90, 0x00)),
                        f"EC KeyPair generation {label}"))
    rsa = _rsa_512_fixture()
    messages = {
        10: b"JCVM RSA PKCS1",
        12: bytes(63) + b"\x2a",
        15: b"JCVM RSA OAEP",
    }
    for algorithm, message in messages.items():
        data = rsa[0].to_bytes(64, "big") + b"\x01\x00\x01" + \
            rsa[1].to_bytes(64, "big") + message
        command = bytes((0x80, 0x14, algorithm, 0, len(data))) + data + b"\x00"
        results.append((command, message + b"\x90\x00",
                        f"RSA cipher algorithm={algorithm} bytes={len(message)}"))
    results.extend(rsa_padding_negatives(rsa))
    n, d, e = rsa
    # This one-shot case grows the RSA Signature workspace beyond 64 bytes.
    message = bytes(range(80))
    digest = hashlib.sha1(message).digest()
    digest_info = bytes.fromhex("3021300906052b0e03021a05000414") + digest
    encoded = b"\x00\x01" + b"\xff" * (64 - len(digest_info) - 3) + b"\x00" + digest_info
    expected_signature = pow(int.from_bytes(encoded, "big"), d, n).to_bytes(64, "big")
    modulus = n.to_bytes(64, "big")
    private_exponent = d.to_bytes(64, "big")
    public_exponent = e.to_bytes(3, "big")
    sign_data = modulus + private_exponent + message
    results.append((bytes((0x80, 0x15, 10, 0, len(sign_data))) + sign_data + b"\x00",
                    expected_signature + b"\x90\x00", "RSA SHA1 PKCS1 sign"))
    verify_data = modulus + bytes((len(public_exponent),)) + public_exponent + message + expected_signature
    results.append((bytes((0x80, 0x15, 10, 1, len(verify_data))) + verify_data + b"\x00",
                    b"\x01\x90\x00", "RSA SHA1 PKCS1 verify"))
    rejected_signature = bytearray(expected_signature)
    rejected_signature[-1] ^= 1
    verify_bad = modulus + bytes((len(public_exponent),)) + public_exponent + message + rejected_signature
    results.append((bytes((0x80, 0x15, 10, 1, len(verify_bad))) + verify_bad + b"\x00",
                    b"\x00\x90\x00", "RSA SHA1 PKCS1 reject bad signature"))
    verify_out_of_range = modulus + bytes((len(public_exponent),)) + public_exponent + message + modulus
    results.append((bytes((0x80, 0x15, 10, 1, len(verify_out_of_range))) + verify_out_of_range + b"\x00",
                    b"\x00\x90\x00", "RSA SHA1 PKCS1 reject signature equal to modulus"))
    prehash_sign = modulus + private_exponent + digest
    results.append((bytes((0x80, 0x15, 10, 2, len(prehash_sign))) + prehash_sign + b"\x00",
                    expected_signature + b"\x90\x00", "RSA SHA1 PKCS1 precomputed sign"))
    prehash_verify = modulus + bytes((len(public_exponent),)) + public_exponent + digest + expected_signature
    results.append((bytes((0x80, 0x15, 10, 3, len(prehash_verify))) + prehash_verify + b"\x00",
                    b"\x01\x90\x00", "RSA SHA1 PKCS1 precomputed verify"))
    rsa768 = _rsa_fixture(768)
    n, d, e = rsa768
    modulus = n.to_bytes(96, "big")
    private_exponent = d.to_bytes(96, "big")
    public_exponent = e.to_bytes(3, "big")
    signature_algorithms = {
        39: (hashlib.sha224, "302d300d06096086480165030402040500041c"),
        40: (hashlib.sha256, "3031300d060960864801650304020105000420"),
        41: (hashlib.sha384, "3041300d060960864801650304020205000430"),
        42: (hashlib.sha512, "3051300d060960864801650304020305000440"),
    }
    for algorithm, (digest_function, prefix_hex) in signature_algorithms.items():
        message = f"JCVM RSA SHA{algorithm} PKCS1".encode("ascii")
        digest = digest_function(message).digest()
        digest_info = bytes.fromhex(prefix_hex) + digest
        encoded = b"\x00\x01" + b"\xff" * (96 - len(digest_info) - 3) + b"\x00" + digest_info
        expected_signature = pow(int.from_bytes(encoded, "big"), d, n).to_bytes(96, "big")
        sign_data = modulus + private_exponent + message
        results.append((bytes((0x80, 0x15, algorithm, 0, len(sign_data))) + sign_data + b"\x00",
                        expected_signature + b"\x90\x00", f"RSA SHA-{digest_function().name} PKCS1 sign"))
        verify_data = modulus + bytes((len(public_exponent),)) + public_exponent + message + expected_signature
        results.append((bytes((0x80, 0x15, algorithm, 1, len(verify_data))) + verify_data + b"\x00",
                        b"\x01\x90\x00", f"RSA SHA-{digest_function().name} PKCS1 verify"))
        invalid_signature = bytearray(expected_signature)
        invalid_signature[-1] ^= 1
        verify_bad = modulus + bytes((len(public_exponent),)) + public_exponent + message + invalid_signature
        results.append((bytes((0x80, 0x15, algorithm, 1, len(verify_bad))) + verify_bad + b"\x00",
                        b"\x00\x90\x00", f"RSA SHA-{digest_function().name} reject bad signature"))
        # Short APDUs cap the data field at 255 bytes. A 768-bit RSA key plus
        # SHA-512 hash and signature takes 256 bytes before APDU metadata.
        if algorithm != 42:
            prehash_sign = modulus + private_exponent + digest
            results.append((bytes((0x80, 0x15, algorithm, 2, len(prehash_sign))) + prehash_sign + b"\x00",
                            expected_signature + b"\x90\x00", f"RSA SHA-{digest_function().name} precomputed sign"))
            prehash_verify = modulus + bytes((len(public_exponent),)) + public_exponent + digest + expected_signature
            results.append((bytes((0x80, 0x15, algorithm, 3, len(prehash_verify))) + prehash_verify + b"\x00",
                            b"\x01\x90\x00", f"RSA SHA-{digest_function().name} precomputed verify"))
    pss_algorithms = {
        21: (hashlib.sha1, 512, 20),
        43: (hashlib.sha224, 768, 0),
        44: (hashlib.sha256, 768, 0),
        45: (hashlib.sha384, 896, 0),
        46: (hashlib.sha512, 736, 0),
    }
    for algorithm, (digest_function, bits, parameter_salt_length) in pss_algorithms.items():
        n, d, e = _rsa_fixture(bits)
        key_length = (bits + 7) // 8
        modulus = n.to_bytes(key_length, "big")
        private_exponent = d.to_bytes(key_length, "big")
        public_exponent = e.to_bytes(3, "big")
        message = f"JCVM PSS algorithm={algorithm}".encode("ascii")

        # Exercise signing with each algorithm's default salt length where the
        # short APDU can carry the fixture key; SHA-512 uses a zero-salt
        # parameterized precomputed-hash case to fit the short APDU limit.
        if algorithm != 46:
            sign_data = modulus + private_exponent + message
            command = bytes((0x80, 0x15, algorithm, 0, len(sign_data))) + sign_data + b"\x00"
            results.append((command, b"\x01\x90\x00",
                            f"RSA SHA-{digest_function().name} PSS default-salt sign/verify"))

        digest = digest_function(message).digest()
        salt = bytes(range(parameter_salt_length))
        em_bits = bits - 1
        em_length = (em_bits + 7) // 8
        db_length = em_length - len(digest) - 1
        h = digest_function(bytes(8) + digest + salt).digest()
        db = bytes(db_length - len(salt) - 1) + b"\x01" + salt
        mask_input = h
        mask = bytearray()
        counter = 0
        while len(mask) < db_length:
            mask.extend(digest_function(mask_input + counter.to_bytes(4, "big")).digest())
            counter += 1
        masked_db = bytearray(a ^ b for a, b in zip(db, mask[:db_length]))
        unused_bits = 8 * em_length - em_bits
        masked_db[0] &= 0xff >> unused_bits
        encoded = bytes(masked_db) + h + b"\xbc"
        encoded = encoded.rjust(key_length, b"\x00")
        signature_value = pow(int.from_bytes(encoded, "big"), d, n).to_bytes(key_length, "big")

        if algorithm == 46:
            # PSS init parameters are a two-byte Java Card short. Zero salt
            # keeps the 736-bit SHA-512 vector below short-APDU Lc=256.
            sign_data = modulus + private_exponent + digest
            command = bytes((0x80, 0x15, algorithm, 6, len(sign_data))) + sign_data + b"\x00"
            results.append((command, b"\x01\x90\x00", "RSA SHA-512 PSS precomputed sign, salt=0"))
            verify_data = modulus + bytes((len(public_exponent),)) + public_exponent + digest + signature_value
            command = bytes((0x80, 0x15, algorithm, 7, len(verify_data))) + verify_data + b"\x00"
        else:
            verify_data = modulus + bytes((len(public_exponent),)) + public_exponent + message + signature_value
            verify_operation = 1 if parameter_salt_length == len(digest) else 5
            command = bytes((0x80, 0x15, algorithm, verify_operation, len(verify_data))) + verify_data + b"\x00"
        results.append((command, b"\x01\x90\x00",
                        f"RSA SHA-{digest_function().name} PSS known signature, salt={parameter_salt_length}"))
        invalid_signature = bytearray(signature_value)
        invalid_signature[-1] ^= 1
        if algorithm == 46:
            invalid_data = modulus + bytes((len(public_exponent),)) + public_exponent + digest + invalid_signature
            operation = 7
        else:
            invalid_data = modulus + bytes((len(public_exponent),)) + public_exponent + message + invalid_signature
            operation = verify_operation
        command = bytes((0x80, 0x15, algorithm, operation, len(invalid_data))) + invalid_data + b"\x00"
        results.append((command, b"\x00\x90\x00",
                        f"RSA SHA-{digest_function().name} PSS reject modified signature"))

    # ISO 9796-2 scheme 1 with an implicit trailer. Build reference blocks
    # independently, covering both full and partial message recovery.
    n, d, e = _rsa_fixture(512)
    modulus = n.to_bytes(64, "big")
    private_exponent = d.to_bytes(64, "big")
    public_exponent = e.to_bytes(3, "big")
    for message in (b"JCVM ISO9796-2", bytes(range(70))):
        digest = hashlib.sha1(message).digest()
        delta = 64 - len(digest) - 1
        excess_bits = (len(digest) + len(message)) * 8 + 8 + 4 - 512
        recovered_length = (len(message) - ((excess_bits + 7) // 8)
                            if excess_bits > 0 else len(message))
        block = bytearray(64)
        block[delta:delta + len(digest)] = digest
        message_offset = delta - recovered_length
        block[message_offset:message_offset + recovered_length] = message[:recovered_length]
        if message_offset > 1:
            block[1:message_offset] = b"\xbb" * (message_offset - 1)
            block[message_offset - 1] ^= 1
            block[0] = 0x6b if excess_bits > 0 else 0x4b
        else:
            block[0] = 0x6a if excess_bits > 0 else 0x4a
        block[-1] = 0xbc
        signature_value = pow(int.from_bytes(block, "big"), d, n).to_bytes(64, "big")
        sign_data = modulus + private_exponent + message
        results.append((bytes((0x80, 0x15, 9, 0, len(sign_data))) + sign_data + b"\x00",
                        signature_value + b"\x90\x00",
                        f"RSA SHA1 ISO9796-2 sign bytes={len(message)}"))
        verify_data = modulus + bytes((len(public_exponent),)) + public_exponent + message + signature_value
        results.append((bytes((0x80, 0x15, 9, 1, len(verify_data))) + verify_data + b"\x00",
                        b"\x01\x90\x00",
                        f"RSA SHA1 ISO9796-2 verify bytes={len(message)}"))
        altered = bytearray(message)
        altered[-1] ^= 1
        invalid_data = modulus + bytes((len(public_exponent),)) + public_exponent + altered + signature_value
        results.append((bytes((0x80, 0x15, 9, 1, len(invalid_data))) + invalid_data + b"\x00",
                        b"\x00\x90\x00",
                        f"RSA SHA1 ISO9796-2 reject altered message bytes={len(message)}"))
        sign_data = modulus + private_exponent + message
        results.append((bytes((0x80, 0x15, 30, 0, len(sign_data))) + sign_data + b"\x00",
                        signature_value + recovered_length.to_bytes(2, "big") + b"\x90\x00",
                        f"RSA SHA1 ISO9796-2 MR sign bytes={len(message)}"))
        suffix = message[recovered_length:]
        mr_verify_data = modulus + bytes((len(public_exponent),)) + public_exponent + message + signature_value
        results.append((bytes((0x80, 0x15, 30, 1, len(mr_verify_data))) + mr_verify_data + b"\x00",
                        b"\x01" + recovered_length.to_bytes(2, "big") + b"\x90\x00",
                        f"RSA SHA1 ISO9796-2 MR verify bytes={len(message)} recovered={recovered_length}"))
        if suffix:
            results.append((bytes((0x80, 0x15, 30, 2, len(mr_verify_data))) + mr_verify_data + b"\x00",
                            b"\x00" + recovered_length.to_bytes(2, "big") + b"\x90\x00",
                            f"RSA SHA1 ISO9796-2 MR reject altered suffix bytes={len(message)}"))
        if message == b"JCVM ISO9796-2":
            results.append((bytes((0x80, 0x15, 30, 3, len(mr_verify_data))) +
                            mr_verify_data + b"\x00",
                            b"\x01" + recovered_length.to_bytes(2, "big") +
                            b"\x90\x00",
                            "RSA SHA1 ISO9796-2 recovery state survives aborted transaction"))
    transaction_digest = bytes((0x80, 0x2C, 4, 0, 3)) + b"def\x00"
    results.append((transaction_digest, hashlib.sha256(b"abcdef").digest() +
                    b"\x90\x00",
                    "MessageDigest state survives an aborted transaction"))
    staged_digest = bytes((0x80, 0x2A, 4, 0, 3)) + b"abc\x00"
    results.append((staged_digest, b"\x01\x90\x00",
                    "MessageDigest update before warm reset"))
    reset_digest = bytes((0x80, 0x2B, 4, 0, 0))
    results.append((reset_digest, hashlib.sha256(b"").digest() + b"\x90\x00",
                    "MessageDigest starts empty after warm reset"))
    cold_stage_digest = bytes((0x80, 0x2A, 4, 0, 3)) + b"xyz\x00"
    results.append((cold_stage_digest, b"\x01\x90\x00",
                    "MessageDigest update before cold restore"))
    return results


def _rsa_512_fixture() -> tuple[int, int, int]:
    return _rsa_fixture(512)


def _rsa_fixture(bits: int) -> tuple[int, int, int]:
    rng = random.Random(0x52434152 + bits)
    small_primes = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)

    def probable_prime(candidate: int) -> bool:
        if any(candidate % prime == 0 for prime in small_primes):
            return False
        d = candidate - 1
        shifts = 0
        while d & 1 == 0:
            shifts += 1
            d >>= 1
        for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            value = pow(base, d, candidate)
            if value in (1, candidate - 1):
                continue
            for _ in range(shifts - 1):
                value = (value * value) % candidate
                if value == candidate - 1:
                    break
            else:
                return False
        return True

    def next_prime() -> int:
        while True:
            prime_bits = bits // 2
            candidate = rng.getrandbits(prime_bits) | (1 << (prime_bits - 1)) | 1
            if probable_prime(candidate):
                return candidate

    e = 65537
    while True:
        p, q = next_prime(), next_prime()
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            n = p * q
            if n.bit_length() == bits:
                return n, pow(e, -1, phi), e


ECDSA_LIFETIME_MESSAGE = b"ECDSA key lifetime"


def ecdsa_lifetime_sequence():
    """RV-20261106-57 matrix: (apdu, expected, label, digest, reset_after).

    expected is the signing scalar for a signature, bytes for exact data, or
    None for a SELECT whose data is not checked.
    """
    message = ECDSA_LIFETIME_MESSAGE
    select_manager = bytes.fromhex("00A4040008A00000015100000000")
    select_applet = bytes.fromhex(f"00A4040009{APPLET_AID}00")
    steps = []

    def add(apdu, expected, label, digest, reset=False):
        steps.append((apdu, expected, label, digest, reset))

    for algorithm, digest in ((33, hashes.SHA256()), (34, hashes.SHA384())):
        def sign(operation, scalar, label, reset=False):
            apdu = bytes((0x80, 0x17, algorithm, operation, len(message)))
            add(apdu + message + b"\x00", scalar, label, digest, reset)

        state = bytes((0x80, 0x17, algorithm, 4, 0))
        for operation, label in ((1, "persistent"), (2, "clear-on-reset"),
                                 (3, "clear-on-deselect")):
            sign(operation, 1, label)
        add(select_manager, None, "deselect", digest)
        add(select_applet, None, "reselect", digest)
        add(state, b"\x00\x02", "cleared on deselect", digest)
        sign(5, 2, "reload after deselect")

        sign(2, 1, "clear-on-reset before deselect")
        add(select_manager, None, "deselect", digest)
        add(select_applet, None, "reselect", digest)
        add(state, b"\x01\x00", "clear-on-reset survives deselect", digest, reset=True)
        add(select_applet, None, "select after reader reset", digest)
        add(state, b"\x00\x02", "cleared on reader reset", digest)
        sign(5, 2, "reload after reader reset")
        sign(1, 1, "persistent before reader reset", reset=True)
        add(select_applet, None, "select after reader reset", digest)
        add(state, b"\x01\x00", "persistent survives reader reset", digest)
    return steps


def verify_ecdsa_lifetime_step(expected, label, digest, data) -> None:
    if isinstance(expected, int):
        public = ec.derive_private_key(expected, ec.SECP256R1()).public_key()
        try:
            public.verify(data, ECDSA_LIFETIME_MESSAGE, ec.ECDSA(digest))
        except InvalidSignature as error:
            raise RuntimeError(f"{digest.name} {label}: invalid signature") from error
    elif expected is not None and data != expected:
        raise RuntimeError(f"{digest.name} {label}: expected {expected.hex()}, got {data.hex()}")
    if expected is not None:
        print(f"TEST:PASS ECDSA {digest.name} {label}")


def check_ecdsa_key_lifetimes_physical(reader: str) -> int:
    """Replay the matrix on a token through ApduTimer, with real card resets."""
    steps = ecdsa_lifetime_sequence()
    build = ROOT / "build/apdu-timer"
    subprocess.run([str(ROOT / "tools/env"), "javac", "-d", str(build),
                    str(ROOT / "tests/hardware/ApduTimer.java")], check=True)
    command = [str(ROOT / "tools/env"), "java", "-cp", str(build), "ApduTimer", reader,
               f"SELECT=00A4040009{APPLET_AID}00"]
    for index, (apdu, _, _, _, reset) in enumerate(steps, start=1):
        command.append(f"S{index}={apdu.hex().upper()}")
        if reset:
            command.append("RESET")
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                               timeout=600)
    print(completed.stdout, end="")
    results = {index: (sw, data) for index, sw, data in re.findall(
        r"^APDU:RESULT label=S(\d+) round=0 sw=([0-9A-F]{4}) data=([0-9A-F]*) ",
        completed.stdout, re.MULTILINE)}
    if completed.returncode or len(results) != len(steps) or \
            "APDU:RESULT label=SELECT round=0 sw=9000" not in completed.stdout:
        print(f"TEST:FAIL ECDSA key lifetimes transport rc={completed.returncode} "
              f"results={len(results)}/{len(steps)}")
        return 1
    for index, (_, expected, label, digest, _) in enumerate(steps, start=1):
        sw, data = results[str(index)]
        if sw != "9000":
            print(f"TEST:FAIL ECDSA {digest.name} {label}: sw={sw}")
            return 1
        verify_ecdsa_lifetime_step(expected, label, digest, bytes.fromhex(data))
    print(f"TEST:SUMMARY ecdsa_key_lifetimes={sum(e is not None for _, e, _, _, _ in steps)} fail=0")
    return 0


def check_ecdsa_key_lifetimes() -> int:
    command = [
        sys.executable, str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--cap-code", str(ROOT / "build/symm-crypto-probe/load-code.bin"),
        "--applet-aid", APPLET_AID, "--package-id", "56", "--passes", "1",
        "--flash-copy", str(ROOT / "build/symm-crypto-probe/flash-ecdsa-lifetimes.bin"),
        "--log", str(ROOT / "build/symm-crypto-probe/ecdsa-lifetimes.log"),
        "--connect-timeout", "15", "--apdu-timeout", "20",
    ]
    checks = []
    for apdu, expected, label, digest, reset in ecdsa_lifetime_sequence():
        if label.startswith("select after reader reset"):
            continue  # the VPCD harness reselects the applet after a reset
        command.extend(("--apdu", apdu.hex(), "--expect-apdu-status", "9000"))
        checks.append((expected, label, digest))
        if reset:
            command.extend(("--reset-after-custom-apdu", str(len(checks))))

    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    print(completed.stdout, end="")
    print(completed.stderr, end="", file=sys.stderr)
    if completed.returncode:
        return completed.returncode
    responses = dict(re.findall(r"^TEST:PASS custom APDU (\d+) response=([0-9A-F]+)$",
                                completed.stdout, re.MULTILINE))
    for index, (expected, label, digest) in enumerate(checks, start=1):
        data = bytes.fromhex(responses[str(index)])[:-2]
        verify_ecdsa_lifetime_step(expected, label, digest, data)
    print(f"TEST:SUMMARY ecdsa_key_lifetimes={sum(expected is not None for expected, _, _ in checks)} fail=0")
    return 0


def check_ec_cofactors() -> int:
    command = [
        sys.executable, str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--cap-code", str(ROOT / "build/symm-crypto-probe/load-code.bin"),
        "--applet-aid", APPLET_AID, "--package-id", "56", "--passes", "1",
        "--flash-copy", str(ROOT / "build/symm-crypto-probe/flash-ec-cofactors.bin"),
        "--log", str(ROOT / "build/symm-crypto-probe/ec-cofactors.log"),
        "--connect-timeout", "15", "--apdu-timeout", "20",
    ]
    cases = ec_cofactor_vectors()
    for index, (apdu, expected, label) in enumerate(cases, start=1):
        print(f"TEST:CASE custom APDU {index} {label}", flush=True)
        command.extend(("--apdu", apdu.hex(), "--expect-apdu-response", expected.hex()))
    completed = subprocess.run(command, cwd=ROOT, check=False)
    if completed.returncode == 0:
        print(f"TEST:SUMMARY ec_cofactor_vectors={len(cases)} fail=0")
    return completed.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--ecdsa-lifetimes-only", action="store_true")
    modes.add_argument("--ec-cofactors-only", action="store_true")
    modes.add_argument("--ecdsa-lifetimes-physical", metavar="READER")
    args = parser.parse_args()
    if args.ecdsa_lifetimes_physical:
        return check_ecdsa_key_lifetimes_physical(args.ecdsa_lifetimes_physical)
    if args.ecdsa_lifetimes_only:
        return check_ecdsa_key_lifetimes()
    if args.ec_cofactors_only:
        return check_ec_cofactors()
    log = ROOT / "artifacts/logs/asymm-crypto-keypair-vpcd-20261027.log"
    command = [
        str(ROOT / "tools/env"), "python3",
        str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--emulator", str(ROOT / "build/choupi-pc/choupi"),
        "--memory", str(ROOT / "build/tests/jcalgtest/algtest-v184-current-empty-flash.bin"),
        "--cap-code", str(ROOT / "build/symm-crypto-probe/load-code.bin"),
        "--rom-mask", str(ROOT / "build/choupi-pc/flash"),
        "--applet-aid", APPLET_AID, "--package-id", "56", "--passes", "2",
        "--flash-copy", str(ROOT / "build/symm-crypto-probe/flash-asymm-vpcd.bin"),
        "--log", str(log), "--connect-timeout", "300",
        "--apdu-timeout", "600",
    ]
    cases = vectors()
    command.extend(("--reset-after-custom-apdu", str(len(cases) - 2),
                    "--resume-apdu", bytes((0x80, 0x2B, 4, 0, 0)).hex(),
                    "--expect-resume-apdu-response",
                    (hashlib.sha256(b"").digest() + b"\x90\x00").hex()))
    # Thousands of APDUs exceed a comfortable command line: pass them as an
    # argparse @file (one argument per line).
    apdu_args = ROOT / "build/symm-crypto-probe/asymm-vpcd-apdus.args"
    apdu_args.parent.mkdir(parents=True, exist_ok=True)
    apdu_args.write_text("".join(
        f"--apdu\n{apdu.hex()}\n--expect-apdu-response\n{expected.hex()}\n"
        for apdu, expected, _label in cases))
    command.append(f"@{apdu_args}")
    completed = subprocess.run(command, cwd=ROOT, check=False)
    if completed.returncode:
        return completed.returncode
    rsa_signature_vectors = sum("RSA SHA" in label for _, _, label in cases)
    ecdsa_vectors = sum("ECDSA algorithm=" in label for _, _, label in cases)
    agreement_vectors = sum(
        label.startswith(("EC key agreement", "EC DH ", "EC DHC "))
        for _, _, label in cases
    )
    keypair_vectors = sum("EC KeyPair generation" in label
                          for _, _, label in cases)
    rsa_keypair_vectors = sum("RSA" in label and "generation" in label
                              for _, _, label in cases)
    print(f"TEST:SUMMARY asymmetric_vectors={len(cases)} sha_vectors=10 rsa_key_builder_vectors=5 ec_key_builder_vectors=3 ecdsa_vectors={ecdsa_vectors} ec_key_agreement_vectors={agreement_vectors} ec_keypair_vectors={keypair_vectors} rsa_keypair_vectors={rsa_keypair_vectors} rsa_signature_vectors={rsa_signature_vectors} fail=0")
    print(f"TEST:LOG {log}")
    return check_ecdsa_key_lifetimes()


if __name__ == "__main__":
    raise SystemExit(main())
