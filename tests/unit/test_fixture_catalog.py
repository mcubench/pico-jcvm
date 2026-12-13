"""Check fixture identity and reject a corrupt or escaping catalog input."""
from pathlib import Path
import hashlib
import importlib.util
import json
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("fixture_paths", ROOT / "tests/fixtures/paths.py")
paths = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paths)


class FixtureCatalogTest(unittest.TestCase):
    def test_supplied_assets_and_separate_clients(self):
        self.assertGreater(paths.verify(), 48)
        self.assertNotEqual(paths.fixture_path("jcalgtest.client").read_bytes(),
                            paths.fixture_path("api.client").read_bytes())
        self.assertIn("1.8.5", str(paths.fixture_path("jcalgtest.cap")))

    def test_ectester_assets_and_runner_are_pinned(self):
        expected = {
            "ectester.cap": "0b4d493607dd9d4ff0234fca344a6d086c606c90670b608fad2906a4afd6d708",
            "ectester.reader": "6b8281dbfa1967733150da42f8fc9477e00ceb75877f6fdabd6b6e4667106c7c",
        }
        for key, digest in expected.items():
            self.assertEqual(hashlib.sha256(paths.fixture_path(key).read_bytes()).hexdigest(), digest)
        wrapper = (ROOT / "tools/run-ectester-physical").read_text()
        self.assertNotIn("inbox/ectester", wrapper)
        self.assertNotIn("build/external-test", wrapper)
        self.assertIn("tests/hardware/ExactReader.java", wrapper)

    def test_corruption_and_path_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            location = root / "tests/fixtures/manifest.json"
            location.parent.mkdir(parents=True)
            record = {"path": "input.cap", "size": 1, "sha256": "0" * 64}
            location.write_text(json.dumps({"assets": {"cap": "input.cap"}, "files": [record]}))
            (root / "input.cap").write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "integrity"):
                paths.verify(root)
            location.write_text(json.dumps({"assets": {"cap": "../outside.cap"}}))
            with self.assertRaisesRegex(ValueError, "escapes"):
                paths.fixture_path("cap", root)


if __name__ == "__main__":
    unittest.main()
