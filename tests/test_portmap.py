import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from portmap.cli import main
from portmap.demo import write_demo
from portmap.diff import compare
from portmap.models import categorize
from portmap.parsers import ParseError, load_scan, parse_generic_csv, parse_generic_json, parse_nmap_xml
from portmap.report import diff_to_html, to_html, to_markdown

NMAP = b"""<?xml version="1.0"?><nmaprun>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><hostnames><hostname name="web01"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4"/></port>
<port protocol="tcp" portid="23"><state state="closed"/></port></ports></host>
<host><status state="down"/><address addr="10.0.0.9" addrtype="ipv4"/></host></nmaprun>"""


class CategorizeTests(unittest.TestCase):
    def test_known_ports_and_service_hints(self):
        self.assertEqual(categorize(22, ""), "remote-access")
        self.assertEqual(categorize(80, ""), "web")
        self.assertEqual(categorize(9999, "mysql"), "database")
        self.assertEqual(categorize(9999, ""), "other")


class ParserTests(unittest.TestCase):
    def test_nmap_open_ports_only(self):
        scan = parse_nmap_xml(NMAP, "x")
        self.assertEqual(len(scan.hosts), 1)
        self.assertEqual(scan.hosts[0].label, "10.0.0.5 (web01)")
        self.assertEqual([p.key for p in scan.hosts[0].ports], ["22/tcp"])

    def test_nmap_rejects_bad_input(self):
        for bad in (b"<html/>", b"not xml", b'<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>'):
            with self.assertRaises(ParseError):
                parse_nmap_xml(bad, "x")

    def test_csv_and_json(self):
        csv_scan = parse_generic_csv(b"host,port,proto,service\n10.0.0.1,80,tcp,http\n10.0.0.1,443,tcp,https\n", "c")
        self.assertEqual(len(csv_scan.hosts), 1)
        self.assertEqual(len(csv_scan.hosts[0].ports), 2)
        json_scan = parse_generic_json(b'[{"host":"10.0.0.2","port":22,"service":"ssh"}]', "j")
        self.assertEqual(json_scan.hosts[0].ports[0].category, "remote-access")
        with self.assertRaises(ParseError):
            parse_generic_csv(b"a,b\n1,2\n", "c")
        with self.assertRaises(ParseError):
            parse_generic_json(b"{}", "c")
        with self.assertRaises(ParseError):
            parse_generic_json(b'[{"port": 80}]', "c")  # no host

    def test_detect_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "s.xml")
            p.write_bytes(NMAP)
            self.assertEqual(len(load_scan(p).hosts), 1)
            with self.assertRaises(ParseError):
                load_scan(Path(d, "missing.xml"))


class DiffTests(unittest.TestCase):
    def test_new_changed_gone(self):
        before, after = write_demo(Path(tempfile.mkdtemp()))
        d = compare(load_scan(before), load_scan(after))
        statuses = {h.address: h.status for h in d.hosts}
        self.assertEqual(statuses["10.0.0.20"], "new-host")
        self.assertEqual(statuses["10.0.0.9"], "gone-host")
        self.assertEqual(statuses["10.0.0.5"], "changed")
        changed = next(h for h in d.hosts if h.address == "10.0.0.5")
        self.assertEqual(changed.new_ports, ["8080/tcp"])
        self.assertEqual(changed.closed_ports, ["3306/tcp"])

    def test_identical_scans_are_unchanged(self):
        s = parse_nmap_xml(NMAP, "x")
        d = compare(s, s)
        self.assertTrue(all(h.status == "unchanged" for h in d.hosts))
        self.assertEqual(d.summary()["unchanged"], 1)


class ReportTests(unittest.TestCase):
    def test_html_escapes_untrusted_names(self):
        from portmap.models import Host, Port, Scan
        scan = Scan("<b>x</b>", [Host("10.0.0.1", "<script>alert(1)</script>", [Port(80, "tcp", "<img onerror=1>", "", "web")])])
        page = to_html(scan, "now")
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("|", to_markdown(scan, "now"))

    def test_diff_html_renders(self):
        before, after = write_demo(Path(tempfile.mkdtemp()))
        d = compare(load_scan(before), load_scan(after))
        page = diff_to_html(d, "now")
        self.assertIn("New host", page)
        self.assertIn("10.0.0.20", page)


class CliTests(unittest.TestCase):
    def cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(list(argv))
        return code, buf.getvalue()

    def test_scan_and_compare_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            before, after = write_demo(Path(d))
            code, out = self.cli("scan", str(before), "--html", f"{d}/h.html")
            self.assertEqual(code, 0)
            self.assertIn("web01", out)
            self.assertTrue(Path(d, "h.html").exists())
            code, out = self.cli("compare", str(before), str(after), "--html", f"{d}/diff.html")
            self.assertEqual(code, 1)  # a new host appeared
            self.assertIn("new-host", out)
            self.assertTrue(Path(d, "diff.html").exists())

    def test_missing_file_errors(self):
        self.assertEqual(self.cli("scan", "/no/such.xml")[0], 2)

    def test_demo(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = self.cli("demo", "--out", d)
            self.assertEqual(code, 0)
            self.assertTrue(Path(d, "diff.html").exists())


if __name__ == "__main__":
    unittest.main()
