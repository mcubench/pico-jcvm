#!/usr/bin/env python3
"""With CHOUPI_SELFTEST_FAIL_MASK=32 (FN-DSA KAT forced failed; test-hook builds
only): NamedParameterSpec/buildKey refuse FN-DSA, but does Signature.getInstance?"""
import os, subprocess, sys
from pathlib import Path
ROOT = Path("/home/agentdev/projects/pico2-jcvm"); HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tests/integration"))
import pqc_vectors as pv
b = pv.Builder()
b.add(pv.apdu(0x29, data=pv.s16(0x7E01), le=True), pv.crypto(pv.NO_SUCH_ALGORITHM), "NPS FN-DSA-512 refused (mask active?)")
b.build(1, 0x7E01, pv.ATTR_PRIVATE, "buildKey FN-DSA-512 refused", pv.crypto(pv.NO_SUCH_ALGORITHM))
b.add(pv.apdu(0x40, 0x70, le=True), pv.crypto(pv.NO_SUCH_ALGORITHM), "Signature.getInstance(0x70) expected NO_SUCH_ALGORITHM")
b.add(pv.apdu(0x40, 0x71, le=True), pv.crypto(pv.NO_SUCH_ALGORITHM), "Signature.getInstance(0x71) expected NO_SUCH_ALGORITHM")
empty = HERE / "empty-kat.bin"; empty.write_bytes(b"")
cmd = [str(ROOT / "tools/env"), "python3", str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
       "--emulator", str(ROOT / "build/choupi-pc/choupi"), "--cap-code", str(HERE / "load-code.bin"),
       "--rom-mask", str(ROOT / "build/choupi-pc/flash"), "--applet-aid", "A00000015100030101",
       "--package-id", "56", "--passes", "1", "--memory", str(empty),
       "--flash-copy", str(HERE / "flash-kat.bin"), "--log", str(HERE / "e2e-kat.log"),
       "--connect-timeout", "120", "--apdu-timeout", "30"]
for apdu, exp, _ in b.cases:
    cmd += ["--apdu", apdu.hex(), "--expect-apdu-response", exp.hex()]
env = dict(os.environ, CHOUPI_SELFTEST_FAIL_MASK="32")
p = subprocess.run(cmd, cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
print("\n".join(l for l in p.stdout.splitlines() if "custom" in l or "FAIL" in l or "SUMMARY" in l))
print("rc", p.returncode)
