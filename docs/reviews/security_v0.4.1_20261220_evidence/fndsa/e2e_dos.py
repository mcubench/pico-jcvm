#!/usr/bin/env python3
"""E2E on the PC emulator (build/choupi-pc, max_crypto) with the pinned probe
CAP: a malformed FN-DSA private key (valid header, f=1,g=1,F=0) is accepted by
setEncoded and then Signature.sign never returns. Usage: e2e_dos.py SET TIMEOUT"""
import subprocess, sys, time
from pathlib import Path
ROOT = Path("/home/agentdev/projects/pico2-jcvm")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tests/integration"))
import pqc_vectors as pv  # noqa: E402

number = int(sys.argv[1]); timeout = sys.argv[2]
name = pv.FN_NAME[number]; pk_len, sk_len, sig_len = pv.FN_SIZES[number]
bad = bytes.fromhex((HERE / f"sk{number}_bad.hex").read_text().strip())
assert len(bad) == sk_len
b = pv.Builder()
A, B, C, D = pv.A, pv.B, pv.C, pv.D
b.build(0, name, pv.ATTR_PUBLIC, "pk")
b.build(1, name, pv.ATTR_PRIVATE, "sk")
b.add(pv.apdu(0x23, 0, 1), pv.OK, "generateKeyPair (control)")
b.write(C, bytes(range(33)), "msg")
b.add(pv.apdu(0x40, pv.SIG_FN_DSA, le=True), bytes((pv.SIG_FN_DSA,)) + pv.OK, "getInstance")
b.add(pv.apdu(0x41, 1, pv.MODE_SIGN), pv.OK, "init sign (control)")
b.add(pv.apdu(0x42, data=pv.s16(C, 33, B, 0), le=True), pv.s16(sig_len, sig_len) + pv.OK, "sign (control)")
b.write(B, bad, "malformed sk")
b.set_encoded(1, B, sk_len, "setEncoded malformed sk ACCEPTED", pv.OK)
b.add(pv.apdu(0x41, 1, pv.MODE_SIGN), pv.OK, "init sign malformed")
b.add(pv.apdu(0x42, data=pv.s16(C, 33, A, 0), le=True), pv.s16(sig_len, sig_len) + pv.OK, "sign malformed (expect hang)")
for i, (_, _, l) in enumerate(b.cases, 1):
    print(f"APDU {i}: {l}")
empty = HERE / f"empty-{number}.bin"; empty.write_bytes(b"")
cmd = [str(ROOT / "tools/env"), "python3", str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
       "--emulator", str(ROOT / "build/choupi-pc/choupi"), "--cap-code", str(HERE / "load-code.bin"),
       "--rom-mask", str(ROOT / "build/choupi-pc/flash"), "--applet-aid", "A00000015100030101",
       "--package-id", "56", "--passes", "1", "--memory", str(empty),
       "--flash-copy", str(HERE / f"flash-{number}.bin"), "--log", str(HERE / f"e2e-{number}.log"),
       "--connect-timeout", "300", "--apdu-timeout", timeout]
for apdu, exp, _ in b.cases:
    cmd += ["--apdu", apdu.hex(), "--expect-apdu-response", exp.hex()]
t0 = time.monotonic()
p = subprocess.run(cmd, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
print(p.stdout[-6000:])
print(f"rc={p.returncode} elapsed={time.monotonic()-t0:.1f}s")
