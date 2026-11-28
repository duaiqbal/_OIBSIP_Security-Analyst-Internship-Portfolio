"""Unit and property tests for build_register's pure logic."""
import csv
import dataclasses
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_register as br  # noqa: E402

LEVELS = ("Low", "Medium", "High")
SAMPLES = Path(__file__).parent / "samples"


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

    # Feature: oibsip-security-assessment, Property 2: Risk matrix is monotonic
    def test_property_2_matrix_monotonic(self):
        """**Validates: Requirements 3.6**"""
        def rank(likelihood, impact):
            return br.SEVERITY_ORDER.index(br.severity(likelihood, impact))
        for i, likelihood in enumerate(LEVELS):
            for j, impact in enumerate(LEVELS):
                with self.subTest(likelihood=likelihood, impact=impact):
                    base = rank(likelihood, impact)
                    if i + 1 < len(LEVELS):
                        self.assertGreaterEqual(
                            rank(LEVELS[i + 1], impact), base)
                    if j + 1 < len(LEVELS):
                        self.assertGreaterEqual(
                            rank(likelihood, LEVELS[j + 1]), base)


class TestRegister(unittest.TestCase):
    # Feature: oibsip-security-assessment, Property 4: CSV round trip
    def test_property_4_csv_round_trip(self):
        """**Validates: Requirements 5.1, 5.3, 5.4**"""
        width = len(br.FINDING_FIELDS)
        tricky = br.Finding(*(f'v{i}, "q" | a\nb' for i in range(width)))
        plain = br.Finding(*(f"p{i}" for i in range(width)))
        for findings in ([], [tricky], [tricky, plain]):
            with self.subTest(n=len(findings)), \
                    tempfile.TemporaryDirectory() as tmp:
                out_csv = os.path.join(tmp, "r.csv")
                br.write_register(findings, out_csv,
                                  os.path.join(tmp, "r.md"))
                with open(out_csv, newline="", encoding="utf-8") as handle:
                    reader = csv.DictReader(handle)
                    rows = list(reader)
                    self.assertEqual(tuple(reader.fieldnames),
                                     br.FINDING_FIELDS)
                self.assertEqual(
                    rows, [dataclasses.asdict(f) for f in findings])


class TestDiff(unittest.TestCase):
    def setUp(self):
        self.before = br.parse_nmap_xml(
            str(SAMPLES / "sample_nmap_before.xml"))
        self.after = br.parse_nmap_xml(
            str(SAMPLES / "sample_nmap_after.xml"))

    # Feature: oibsip-security-assessment, Property 6: Diff identity
    def test_property_6_diff_identity(self):
        """**Validates: Requirements 6.5**"""
        entries = br.diff_scans(self.before, self.before)
        self.assertTrue(entries)
        for entry in entries:
            with self.subTest(entry=entry):
                self.assertEqual(entry["before_state"], entry["after_state"])

    # Feature: oibsip-security-assessment, Property 7: Diff swap symmetry
    def test_property_7_diff_swap_symmetry(self):
        """**Validates: Requirements 6.2, 6.6**"""
        forward = br.diff_scans(self.before, self.after)
        backward = br.diff_scans(self.after, self.before)
        self.assertTrue(forward)
        swapped = [dict(e, before_state=e["after_state"],
                        after_state=e["before_state"]) for e in forward]
        self.assertEqual(backward, swapped)

    # Feature: oibsip-security-assessment, Property 8: Diff keys are the sorted union  # noqa: E501
    def test_property_8_diff_keys_sorted_union(self):
        """**Validates: Requirements 6.1, 6.3, 6.7**"""
        def keys(records):
            return {(r["host"], r["port"], r["proto"]) for r in records}
        old, new = keys(self.before), keys(self.after)
        entries = br.diff_scans(self.before, self.after)
        got = [(e["host"], e["port"], e["proto"]) for e in entries]
        self.assertEqual(got, sorted(old | new))
        for key, entry in zip(got, entries):
            with self.subTest(key=key):
                self.assertEqual(entry["before_state"] == br.NOT_SCANNED,
                                 key not in old)
                self.assertEqual(entry["after_state"] == br.NOT_SCANNED,
                                 key not in new)


if __name__ == "__main__":
    unittest.main()
