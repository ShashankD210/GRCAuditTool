import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class CliArgumentTests(unittest.TestCase):
    def test_unknown_arguments_are_rejected(self):
        with self.assertRaises(SystemExit) as raised:
            grc_audit.main(["--not-a-real-option"])
        self.assertEqual(raised.exception.code, 2)

    def test_out_requires_a_directory_value(self):
        with self.assertRaises(SystemExit) as raised:
            grc_audit.main(["--out"])
        self.assertEqual(raised.exception.code, 2)

    def test_json_only_writes_utf8_json_and_no_html(self):
        report = {
            "hostname": "hôte",
            "platform": "test",
            "version": grc_audit.VERSION,
            "generated_utc": "2026-01-01T00:00:00Z",
            "score_percent": 100,
            "assessment_coverage_percent": 100,
            "status_counts": {"PASS": 1, "WARN": 0, "FAIL": 0, "INFO": 0, "MANUAL": 0},
            "results": [{"status": "PASS", "control_id": "TEST-1", "title": "Café"}],
        }
        with tempfile.TemporaryDirectory() as output_dir:
            with patch.object(grc_audit, "build_results", return_value=report), \
                 patch.object(grc_audit, "print_banner"), \
                 contextlib.redirect_stdout(io.StringIO()):
                grc_audit.main(["--out", output_dir, "--json-only"])

            files = os.listdir(output_dir)
            self.assertEqual(len(files), 1)
            self.assertTrue(files[0].endswith(".json"))
            with open(os.path.join(output_dir, files[0]), encoding="utf-8") as stream:
                saved = json.load(stream)
            self.assertEqual(saved["hostname"], "hôte")
            self.assertEqual(saved["results"][0]["title"], "Café")

    def test_default_mode_writes_json_and_html(self):
        report = {
            "hostname": "test-host",
            "platform": "test",
            "version": grc_audit.VERSION,
            "generated_utc": "2026-01-01T00:00:00Z",
            "score_percent": 100,
            "assessment_coverage_percent": 100,
            "status_counts": {"PASS": 1, "WARN": 0, "FAIL": 0, "INFO": 0, "MANUAL": 0},
            "results": [{"status": "PASS", "control_id": "TEST-1", "title": "Example"}],
        }
        with tempfile.TemporaryDirectory() as output_dir:
            with patch.object(grc_audit, "build_results", return_value=report), \
                 patch.object(grc_audit, "print_banner"), \
                 patch.object(grc_audit, "render_html", return_value="<html>ok</html>"), \
                 contextlib.redirect_stdout(io.StringIO()):
                grc_audit.main(["--out", output_dir])

            files = os.listdir(output_dir)
            self.assertEqual(len(files), 2)
            self.assertEqual(sum(name.endswith(".json") for name in files), 1)
            self.assertEqual(sum(name.endswith(".html") for name in files), 1)


    def test_html_report_preserves_unicode_text(self):
        report = {
            "hostname": "hôte-東京",
            "platform": "test",
            "version": grc_audit.VERSION,
            "generated_utc": "2026-01-01T00:00:00Z",
            "score_percent": 100,
            "assessment_coverage_percent": 100,
            "status_counts": {"PASS": 1, "WARN": 0, "FAIL": 0, "INFO": 0, "MANUAL": 0},
            "results": [{
                "status": grc_audit.PASS,
                "control_id": "TEST-UNICODE",
                "title": "Café – 安全",
                "category": "Sécurité",
                "detail": "Prüfung bestanden – 東京",
                "mappings": {},
                "benchmark": {},
                "evidence": {"source": "fixture", "captured_at_utc": "2026-01-01T00:00:00Z"},
            }],
        }
        with tempfile.TemporaryDirectory() as output_dir:
            with patch.object(grc_audit, "build_results", return_value=report), \\
                 patch.object(grc_audit, "print_banner"), \\
                 contextlib.redirect_stdout(io.StringIO()):
                grc_audit.main(["--out", output_dir])

            html_files = [name for name in os.listdir(output_dir) if name.endswith(".html")]
            json_files = [name for name in os.listdir(output_dir) if name.endswith(".json")]
            self.assertEqual(len(html_files), 1)
            self.assertEqual(len(json_files), 1)
            with open(os.path.join(output_dir, html_files[0]), encoding="utf-8") as stream:
                rendered = stream.read()
            with open(os.path.join(output_dir, json_files[0]), encoding="utf-8") as stream:
                saved_json = json.load(stream)

            self.assertIn("hôte-東京", rendered)
            self.assertIn("Café – 安全", rendered)
            self.assertIn("Prüfung bestanden – 東京", rendered)
            self.assertEqual(saved_json["hostname"], "hôte-東京")
            self.assertEqual(saved_json["results"][0]["title"], "Café – 安全")

    def test_output_path_that_is_a_file_exits_with_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = os.path.join(temp_dir, "not-a-directory")
            with open(file_path, "w", encoding="utf-8") as stream:
                stream.write("occupied")
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    grc_audit.main(["--out", file_path, "--json-only"])
            self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
