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

    # Feature: oibsip-security-assessment, Req 3.4: invalid levels
    def test_invalid_levels(self):
        """Assert ValueError for bad likelihood or impact values."""
        bad_values = ("low", "", "Critical")
        for bad in bad_values:
            with self.subTest(field="likelihood", value=bad):
                with self.assertRaises(ValueError) as ctx:
                    br.severity(bad, "Low")
                self.assertIn(bad, str(ctx.exception))
            with self.subTest(field="impact", value=bad):
                with self.assertRaises(ValueError) as ctx:
                    br.severity("Low", bad)
                self.assertIn(bad, str(ctx.exception))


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

    # Feature: oibsip-security-assessment, Property 5: Markdown table has one line per Finding  # noqa: E501
    def test_property_5_markdown_one_line_per_finding(self):
        """**Validates: Requirements 5.2, 5.3**"""
        width = len(br.FINDING_FIELDS)
        tricky = br.Finding(*(f'v{i} | pipe\nnewline' for i in range(width)))
        for findings, n in (([], 0), ([tricky], 1)):
            with self.subTest(n=n), \
                    tempfile.TemporaryDirectory() as tmp:
                out_md = os.path.join(tmp, "r.md")
                br.write_register(findings, os.path.join(tmp, "r.csv"),
                                  out_md)
                with open(out_md, encoding="utf-8") as handle:
                    text = handle.read()
                # strip trailing newline added by md_table
                lines = text.rstrip("\n").split("\n")
                self.assertEqual(len(lines), 2 + n)
                expected_pipes = width + 1
                for line in lines:
                    # count unescaped pipes (not preceded by backslash)
                    unescaped = sum(
                        1 for idx, ch in enumerate(line)
                        if ch == "|"
                        and (idx == 0 or line[idx - 1] != "\\"))
                    self.assertEqual(unescaped, expected_pipes)

    # Feature: oibsip-security-assessment, Property 3: Register partition
    def test_property_3_register_partition(self):
        """**Validates: Requirements 4.1, 4.2, 4.4, 4.5, 4.6**"""
        ports = br.parse_nmap_xml(str(SAMPLES / "sample_nmap_normal.xml"))
        nikto_rows = [
            {"PENDING_OI_A": "sample b"},
            {"PENDING_OI_A": "sample a"},
        ]
        findings = br.build_register(
            ports, nikto_rows, "nmap.xml", "nikto.csv")
        open_count = sum(1 for r in ports if r["state"] == "open")
        self.assertEqual(len(findings), open_count + 2)
        for i in range(len(findings) - 1):
            with self.subTest(i=i):
                self.assertLessEqual(findings[i].id, findings[i + 1].id)
        for f in findings:
            with self.subTest(id=f.id):
                self.assertEqual(f.severity, br.PENDING)
                self.assertEqual(f.likelihood, br.PENDING)
                self.assertEqual(f.impact, br.PENDING)
                self.assertEqual(f.rationale, "")
                self.assertEqual(f.remediation, "")
                self.assertEqual(f.status, br.REVIEW_STATUS)

    # Feature: oibsip-security-assessment, Req 4.3: id format
    def test_id_format(self):
        """Assert NMAP-* and NIKTO-* id prefixes appear in results."""
        ports = br.parse_nmap_xml(str(SAMPLES / "sample_nmap_normal.xml"))
        nikto_rows = [{"PENDING_OI_A": "one result"}]
        findings = br.build_register(
            ports, nikto_rows, "nmap.xml", "nikto.csv")
        ids = [f.id for f in findings]
        self.assertTrue(
            any(fid.startswith("NMAP-192.168.56.") for fid in ids))
        self.assertTrue(any(fid == "NIKTO-1" for fid in ids))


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

    # Feature: oibsip-security-assessment, Req 6.4: duplicate key
    def test_duplicate_key(self):
        """Assert ValueError with key in message for duplicate (host,port,proto)."""  # noqa: E501
        records = [
            {"host": "10.0.0.1", "port": 80, "proto": "tcp",
             "state": "open"},
            {"host": "10.0.0.1", "port": 80, "proto": "tcp",
             "state": "filtered"},
        ]
        with self.assertRaises(ValueError) as ctx:
            br.diff_scans(records, [])
        key_str = str(("10.0.0.1", 80, "tcp"))
        self.assertIn(key_str, str(ctx.exception))


class TestCLI(unittest.TestCase):
    # Feature: oibsip-security-assessment, Req 7.4-7.5: CLI exit codes
    def test_missing_nmap_returns_1(self):
        """Non-existent Nmap file causes main() to return 1."""
        rc = br.main([
            "register",
            "--nmap", "nonexistent.xml",
            "--nikto", "x.csv",
            "--out-csv", "x.csv",
            "--out-md", "x.md",
        ])
        self.assertEqual(rc, 1)

    def test_valid_diff_returns_0(self):
        """Valid diff command with real sample files returns 0."""
        with tempfile.TemporaryDirectory() as tmp:
            out_md = os.path.join(tmp, "diff.md")
            rc = br.main([
                "diff",
                "--before", str(SAMPLES / "sample_nmap_before.xml"),
                "--after", str(SAMPLES / "sample_nmap_after.xml"),
                "--out-md", out_md,
            ])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
