"""Parser-focused tests for build_register (Nmap XML + Nikto CSV)."""
import sys
import tempfile
import unittest
from pathlib import Path

SAMPLES = Path(__file__).parent / "samples"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_register as br  # noqa: E402


# Feature: oibsip-security-assessment, Property 9: Parser output is sorted
class TestNmapParser(unittest.TestCase):
    def test_property_9_nmap_sorted(self):
        """parse_nmap_xml returns records sorted by (host, port, proto)."""
        records = br.parse_nmap_xml(str(SAMPLES / "sample_nmap_normal.xml"))
        self.assertTrue(records)
        keys = [(r["host"], r["port"], r["proto"]) for r in records]
        self.assertEqual(keys, sorted(keys))
        for r in records:
            with self.subTest(host=r["host"], port=r["port"]):
                self.assertIsInstance(r["port"], int)

    def test_nmap_no_service_fields_empty(self):
        """Port without <service> element yields empty service/product/version."""
        records = br.parse_nmap_xml(str(SAMPLES / "sample_nmap_normal.xml"))
        # tcp/8080 on 192.168.56.10 has no <service> element
        match = [r for r in records
                 if r["host"] == "192.168.56.10" and r["port"] == 8080
                 and r["proto"] == "tcp"]
        self.assertEqual(len(match), 1)
        r = match[0]
        self.assertEqual(r["service"], "")
        self.assertEqual(r["product"], "")
        self.assertEqual(r["version"], "")

    def test_nmap_empty_returns_empty_list(self):
        """Nmap XML with no hosts returns an empty list."""
        result = br.parse_nmap_xml(str(SAMPLES / "sample_nmap_empty.xml"))
        self.assertEqual(result, [])

    def test_missing_file_raises(self):
        """FileNotFoundError is raised when the path does not exist."""
        path = str(SAMPLES / "does_not_exist.xml")
        with self.assertRaises(FileNotFoundError) as ctx:
            br.parse_nmap_xml(path)
        self.assertIn("does_not_exist.xml", str(ctx.exception))

    def test_malformed_raises_valueerror(self):
        """Truncated/malformed XML raises ValueError containing the path."""
        path = str(SAMPLES / "sample_nmap_malformed.xml")
        with self.assertRaises(ValueError) as ctx:
            br.parse_nmap_xml(path)
        self.assertIn(path, str(ctx.exception))

    def test_wrong_root_raises(self):
        """XML with a root tag other than 'nmaprun' raises ValueError."""
        with tempfile.NamedTemporaryFile(
                suffix=".xml", mode="w", encoding="utf-8",
                delete=False) as fh:
            fh.write("<foo/>")
            path = fh.name
        with self.assertRaises(ValueError) as ctx:
            br.parse_nmap_xml(path)
        msg = str(ctx.exception)
        self.assertIn("foo", msg)
        self.assertIn("nmaprun", msg)

    def test_noportid_raises(self):
        """Port element without portid attribute raises ValueError."""
        path = str(SAMPLES / "sample_nmap_noportid.xml")
        with self.assertRaises(ValueError) as ctx:
            br.parse_nmap_xml(path)
        self.assertIn(path, str(ctx.exception))


class TestNiktoParser(unittest.TestCase):
    def test_nikto_normal_rows(self):
        """Normal CSV returns 3 rows (blank lines excluded), raw strings."""
        rows = br.parse_nikto_csv(str(SAMPLES / "sample_nikto_normal.csv"))
        self.assertEqual(len(rows), 3)
        values = [row["PENDING_OI_A"] for row in rows]
        self.assertEqual(values, [
            "sample result one",
            "sample result two",
            "sample result three",
        ])

    def test_nikto_empty_returns_empty(self):
        """Empty/blank-only CSV file returns an empty list."""
        result = br.parse_nikto_csv(str(SAMPLES / "sample_nikto_empty.csv"))
        self.assertEqual(result, [])

    def test_nikto_badcols_raises(self):
        """Row with wrong column count raises ValueError containing 'line 2'."""
        path = str(SAMPLES / "sample_nikto_badcols.csv")
        with self.assertRaises(ValueError) as ctx:
            br.parse_nikto_csv(path)
        self.assertIn("line 2", str(ctx.exception))

    def test_nikto_missing_raises(self):
        """FileNotFoundError is raised for a nonexistent Nikto CSV path."""
        with self.assertRaises(FileNotFoundError):
            br.parse_nikto_csv(str(SAMPLES / "nonexistent_nikto.csv"))


if __name__ == "__main__":
    unittest.main()
