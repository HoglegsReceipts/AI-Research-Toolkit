import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from inwalls import correlate, crash_compare, diff_engine, file_profile, inspect_text
from inwalls import manifest, markers, runs, transcripts


def cli(name, *args):
    return subprocess.check_output([sys.executable, "-m", "inwalls."+name, *args], encoding="utf8")


class Desktop(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_manifest(self):
        (self.root/"empty").touch()
        row, = manifest.inventory(self.root)
        self.assertEqual(row["size"], 0)
        self.assertEqual(row["sha256"][:8], "e3b0c442")

    def test_run_edit(self):
        log = self.root/"runs.jsonl"
        self.assertEqual(json.loads(cli("runs",log,"--append","examples/prompt.txt","examples/a.txt"))["ok"], 1)
        log.write_text(log.read_text().replace("three", "seven")+"null\n")
        report = runs.verify_log(log)
        self.assertEqual(len(report["tampered"]), 1)
        self.assertEqual(len(report["malformed"]), 1)

    def test_empty_log(self):
        path = self.root/"empty"
        path.touch()
        self.assertNotEqual(runs.verify_log(path)["integrity"], "CLEAN")

    def test_diff(self):
        self.assertEqual(diff_engine.levenshtein("kitten","sitting"), 3)
        self.assertIn("four", json.loads(cli("diff_engine","examples/a.txt","examples/b.txt"))["unified_patch"])

    def test_delimiters(self):
        self.assertIn("repeated 2 times", cli("delimiters","examples/artifact.txt"))

    def test_compare(self):
        report = json.loads(cli("crash_compare","examples/crash_a.txt","examples/crash_b.txt"))
        self.assertEqual(report["team_id"]["common"], [])
        self.assertEqual(report["exception_type"]["common"][0]["type"],"EXC_BAD_ACCESS")

    def test_profile(self):
        result = file_profile.find_hidden_characters("a\u200bb")
        self.assertEqual(next(iter(result.values()))["positions"], [1])
        self.assertIn("sha256",json.loads(cli("file_profile","examples/excerpt.txt"))["hashes"])

    def test_entropy_scale(self):
        self.assertEqual(file_profile.find_high_entropy_sections(b"abcd"*64), [])
        self.assertEqual(file_profile.find_high_entropy_sections(bytes(range(256)))[0]["entropy"], 8)

    def test_plain_text(self):
        out = self.root/"simple"
        cli("unicode_check", "examples/a.txt", "--out", out)
        self.assertNotIn("normalizes differently", (out/"report.txt").read_text(encoding="utf8"))

    def test_unicode(self):
        out = self.root/"report"
        cli("unicode_check", "examples/excerpt.txt", "--out",out)
        self.assertIn("200B",(out/"report.txt").read_text(encoding="utf8").upper())

    def test_events(self):
        row = markers.mark(self.root/"e.jsonl","MARKER")
        self.assertEqual(correlate.millis(row),row["epoch_ms"])
        report = json.loads(cli("correlate","examples/events.jsonl","examples/traffic.jsonl"))
        self.assertEqual((report["slow"],report["server_errors"],report["total"]),(1,1,1))

    def test_time(self):
        with self.assertRaises(ValueError):
            correlate.millis({"ts":"2026-01-01T12:00:00"})
        self.assertEqual(correlate.millis({"ts":"1970-01-01T00:00:00Z"}),0)

    def test_inspection(self):
        self.assertEqual(inspect_text.describe("SGVsbG8=")["size"],5)
        result = inspect_text.describe(Path("examples/claims.txt").read_text())
        self.assertFalse(result["signature_present"])
        self.assertNotIn("demo", str(result))

    def test_word(self):
        with zipfile.ZipFile(self.root/"doc.docx", "w") as doc:
            doc.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Example paragraph</w:t></w:r></w:p></w:body></w:document>')
        out = transcripts.main(self.root)
        self.assertIn("Example paragraph", (out/"D00001.txt").read_text())

    def test_observatory(self):
        cli("observatory","heatline","--input","examples/turns.jsonl","--out",self.root)
        self.assertTrue(list(self.root.rglob("heatline.svg")))

    def test_triage(self):
        self.assertIn("13 synthetic cases passed", cli("triage","--self-test"))

    def test_receipts(self):
        cli("decoder_provenance","--self-test")

    def test_trace(self):
        self.assertIn("PASS: 8 synthetic requests", cli("trace.self_test"))
