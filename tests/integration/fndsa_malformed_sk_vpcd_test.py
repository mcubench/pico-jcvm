#!/usr/bin/env python3
"""v0.4.1 security review F-01: FN-DSA private keys with a malformed body.

Imports, through the unchanged PQC probe CAP on the max_crypto PC emulator,
FN-DSA-512 and -1024 private keys whose header is valid but whose body is not
a key pair from key generation (f=g=1, sparse f and g, F=0, random F, a wrong
public-key hash, an out-of-range coefficient). Before the fix setEncoded
accepted every one, and signing with the first two never returned. Each must
now fail with CryptoException.ILLEGAL_VALUE, and a valid key must still import
and sign afterwards. Expects build/choupi-pc (max_crypto) and build/pqc-probe.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
sys.path.insert(0, str(ROOT / "tests/unit"))
import pqc_vectors as pv  # noqa: E402  (read only: pinned fixture)
from test_pqc_backend import fndsa_malformed_sk  # noqa: E402

APPLET_AID = "A00000015100030101"


def cases():
    b = pv.Builder()
    data = json.loads(pv.FNDSA_VECTORS.read_text())["sets"]
    mu = bytes(range(64))
    for number in (512, 1024):
        v = data[str(number)]
        name = pv.FN_NAME[number]
        _pk_len, sk_len, sig_len = pv.FN_SIZES[number]
        tag = f"FN-DSA-{number}"
        b.add(pv.apdu(0x29, data=pv.s16(name), le=True), pv.s16(name) + pv.OK,
              f"{tag} NamedParameterSpec.getInstance")
        b.build(1, name, pv.ATTR_PRIVATE, f"{tag} buildKey private")
        b.write(pv.C, mu, f"{tag} mu")
        for bad_name, bad_sk in fndsa_malformed_sk(number, v["sk"]).items():
            label = f"{tag} setEncoded malformed sk {bad_name}"
            b.write(pv.B, bytes.fromhex(bad_sk), label)
            b.set_encoded(1, pv.B, sk_len, label, pv.crypto(pv.ILLEGAL_VALUE))
        label = f"{tag} valid sk after rejections"
        b.write(pv.B, bytes.fromhex(v["sk"]), label)
        b.set_encoded(1, pv.B, sk_len, f"{label} setEncoded")
        b.add(pv.apdu(0x40, pv.SIG_FN_DSA_MU, le=True), bytes((pv.SIG_FN_DSA_MU,)) + pv.OK,
              f"{label} Signature.getInstance")
        b.add(pv.apdu(0x41, 1, pv.MODE_SIGN), pv.OK, f"{label} init sign")
        b.add(pv.apdu(0x42, data=pv.s16(pv.C, 64, pv.B, 0), le=True),
              pv.s16(sig_len, sig_len) + pv.OK, f"{label} sign")
    return b.cases


def main() -> int:
    vectors = cases()
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = ROOT / f"artifacts/logs/fndsa-malformed-sk-vpcd-{stamp}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(ROOT / "tools/env"), "python3",
        str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
        "--emulator", str(ROOT / "build/choupi-pc/choupi"),
        "--cap-code", str(ROOT / "build/pqc-probe/load-code.bin"),
        "--rom-mask", str(ROOT / "build/choupi-pc/flash"),
        "--applet-aid", APPLET_AID, "--package-id", "56", "--passes", "1",
        "--flash-copy", str(ROOT / "build/pqc-probe/flash-vpcd-fndsa-sk.bin"),
        "--log", str(log), "--connect-timeout", "300", "--apdu-timeout", "120",
    ]
    for apdu, expected, _label in vectors:
        command.extend(("--apdu", apdu.hex(), "--expect-apdu-response", expected.hex()))
    completed = subprocess.run(command, cwd=ROOT, check=False, stdout=subprocess.PIPE,
                               text=True, timeout=1800)
    failed = 0
    for line in completed.stdout.splitlines():
        if line.startswith("TEST:FAIL custom APDU "):
            failed += 1
            print(f"{line}\n  label: {vectors[int(line.split()[3]) - 1][2]}")
        elif line.startswith("TEST:FAIL"):
            failed += 1
            print(line)
    print(f"TEST:LOG {log}")
    if completed.returncode or failed:
        print(f"TEST:SUMMARY pass=0 fail={max(failed, 1)}")
        return 1
    print(f"TEST:SUMMARY pass={len(vectors)} fail=0")
    print("FNDSA_MALFORMED_SK_VPCD:PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
