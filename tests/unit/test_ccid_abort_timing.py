#!/usr/bin/env python3
"""Verify that late control transfers cannot pass CCID characterization."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests/hardware"), str(ROOT / "tools")]
from ccid_progress_physical import abort_during_command


class CcidAbortTimingTest(unittest.TestCase):
    def test_requires_stall_entirely_inside_command(self):
        command = (10, 30)
        self.assertTrue(abort_during_command(-9, (15, 20), command))
        self.assertFalse(abort_during_command(-9, (31, 40), command))
        self.assertFalse(abort_during_command(-9, (25, 35), command))
        self.assertFalse(abort_during_command(-9, (5, 15), command))
        self.assertFalse(abort_during_command(-9, (15, 20), None))
        self.assertFalse(abort_during_command(0, (15, 20), command))


if __name__ == "__main__":
    unittest.main()
