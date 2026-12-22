#!/usr/bin/env python3
"""Pinned FN-DSA probe vectors (pqc_vectors.vectors(kem=False, dsa=False)) on
build/choupi-pc with scratch flash/log paths (same as test_pqc_vpcd, no repo writes)."""
import subprocess, sys
from pathlib import Path
ROOT = Path("/home/agentdev/projects/pico2-jcvm"); HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tests/integration"))
import pqc_vectors as pv
cases = pv.vectors(kem=False, dsa=False)
empty = HERE / "empty-vec.bin"; empty.write_bytes(b"")
cmd = [str(ROOT / "tools/env"), "python3", str(ROOT / "tests/integration/pc_vpcd_applet_test.py"),
       "--emulator", str(ROOT / "build/choupi-pc/choupi"), "--cap-code", str(HERE / "load-code.bin"),
       "--rom-mask", str(ROOT / "build/choupi-pc/flash"), "--applet-aid", "A00000015100030101",
       "--package-id", "56", "--passes", "1", "--memory", str(empty),
       "--flash-copy", str(HERE / "flash-vec.bin"), "--log", str(HERE / "e2e-vec.log"),
       "--connect-timeout", "300", "--apdu-timeout", "120"]
for apdu, exp, _ in cases:
    cmd += ["--apdu", apdu.hex(), "--expect-apdu-response", exp.hex()]
p = subprocess.run(cmd, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
fails = [l for l in p.stdout.splitlines() if l.startswith(("TEST:FAIL", "TEST:SUMMARY"))]
print("\n".join(fails[:20])); print(f"cases={len(cases)} rc={p.returncode}")
