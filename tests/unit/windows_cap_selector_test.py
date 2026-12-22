"""Check the Windows CAP selector without invoking the flashing script."""
from pathlib import Path
import unittest


class WindowsCapSelector(unittest.TestCase):
    def test_validation_precedes_side_effects(self):
        script = (Path(__file__).resolve().parents[2] /
                  "tools/templates/maxcrypto-windows-run.ps1.in").read_text()
        preflight = script[:script.index("New-Item")]
        self.assertIn("if ($env:PICO_JCVM_RUN_CAP -and @('jc32', 'jc305') "
                      "-notcontains $env:PICO_JCVM_RUN_CAP) { throw ", preflight)
        self.assertIn("$cap = Join-Path $root 'applet-jc32.cap'", preflight)
        self.assertIn("if ($env:PICO_JCVM_RUN_CAP -eq 'jc305') { $cap = Join-Path $root 'applet.cap' }", preflight)
        self.assertIn("if ($mode -eq 'jcmathlib') { $cap = Join-Path $root 'jcmathlib-unit_tests.cap' }", preflight)


if __name__ == "__main__":
    unittest.main()
