"""Unit and property tests for build_register's pure logic."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_register as br  # noqa: E402

LEVELS = ("Low", "Medium", "High")


class TestSeverity(unittest.TestCase):
    # Feature: oibsip-security-assessment, Property 1: Risk matrix is total and matches the table  # noqa: E501
    def test_property_1_matrix_total_and_matches_table(self):
        """**Validates: Requirements 3.1, 3.2, 3.3, 3.5**"""
        expected = iter(
            "Info Low Medium Low Medium High Medium High Critical".split())
        for likelihood in LEVELS:
            for impact in LEVELS:
                with self.subTest(likelihood=likelihood, impact=impact):
                    self.assertEqual(
                        br.severity(likelihood, impact), next(expected))


if __name__ == "__main__":
    unittest.main()
