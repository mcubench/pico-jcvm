#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess

base = Path(__file__).resolve().parents[3] / "build/review-20261207b-capdiff"
manifest = json.loads((base / "manifest.json").read_text())
arguments = []
for control in manifest["controls"]:
    arguments += [control["name"], "accept", control["path"]]
for case in manifest["cases"]:
    expected = "reject" if case["name"] in {
        "duplicate-descriptor", "duplicate-directory", "optional-debug-component"
    } else "any"
    arguments += [case["name"], expected, case["path"]]
environment = dict(os.environ)
environment.update(ASAN_OPTIONS="detect_leaks=0:halt_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
result = subprocess.run([str(base / "native_parse_driver"), *arguments],
                        env=environment, timeout=120)
print(f"NATIVE_DRIVER:COMMAND binary={base / 'native_parse_driver'} cases={len(arguments) // 3} timeout_s=120")
raise SystemExit(result.returncode)
