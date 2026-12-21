#!/usr/bin/env python3
"""Negative tests for the INV-03 ROM native-only gate (tools/rom-api-inventory.py --check).

Requires a full ARM build (./tools/build arm). Each case edits a copy of the
migration manifest and expects the gate to reject the linked image.
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "tools/rom-api-inventory.py"
MANIFEST = REPO / "config/inv03-migration.json"
BUILT = (REPO / "build/arm/pico2_choupi.elf").exists()


def run_check(manifest: dict) -> subprocess.CompletedProcess:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(manifest, handle)
    try:
        return subprocess.run([sys.executable, TOOL, "--check", "--quiet", "--manifest", handle.name],
                              capture_output=True, text=True, check=False)
    finally:
        Path(handle.name).unlink()


@unittest.skipUnless(BUILT, "needs ./tools/build arm")
class RomNativeCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads(MANIFEST.read_text())

    def test_current_manifest_passes(self) -> None:
        result = run_check(self.manifest)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ROM_NATIVE_CHECK:PASS", result.stdout)

    def test_manifest_cannot_approve_java_body(self) -> None:
        # Phase 10: no Java body is allowed, so a "java" entry fails even
        # for a method that is native in the image.
        native = next(m for m in self.manifest["methods"] if m["status"] == "native")
        native["status"] = "java"
        result = run_check(self.manifest)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest approves a Java body", result.stdout)

    def test_missing_native_binding_fails(self) -> None:
        self.manifest["methods"].append({
            "package": "javacard/framework", "class": "Util",
            "signature": "Util/noSuchMethod()V", "phase": 1,
            "category": "functional", "status": "native", "evidence": None})
        result = run_check(self.manifest)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lacks binding", result.stdout)

    def test_stale_java_entry_fails(self) -> None:
        self.manifest["methods"].append({
            "package": "java/lang", "class": "Object",
            "signature": "Object/<init>()V", "phase": 1,
            "category": "functional", "status": "java", "evidence": None})
        result = run_check(self.manifest)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest approves a Java body", result.stdout)


if __name__ == "__main__":
    unittest.main()
