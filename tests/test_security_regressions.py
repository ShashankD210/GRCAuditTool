import unittest

import os
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))
import grc_audit


class SecurityConfigurationRegressionTests(unittest.TestCase):
    def test_check_exceptions_fail_closed_to_manual(self):
        check = grc_audit.Check('TEST-EXCEPTION', 'exception', 'Tests', lambda: (_ for _ in ()).throw(RuntimeError('fixture failure')))
        result = check.run()
        self.assertEqual(result['status'], grc_audit.MANUAL)
        self.assertIn('manual verification is required', result['detail'])

    def test_unsupported_check_status_fails_closed_to_manual(self):
        check = grc_audit.Check('TEST-STATUS', 'invalid status', 'Tests', lambda: ('UNKNOWN', 'untrusted status'))
        result = check.run()
        self.assertEqual(result['status'], grc_audit.MANUAL)
        self.assertIn('unsupported status', result['detail'])

    def test_html_report_escapes_untrusted_result_fields(self):
        report = {
            'hostname': 'host<script>alert(1)</script>',
            'platform': 'macOS',
            'generated_utc': '2026-12-23T12:00:00+00:00',
            'version': grc_audit.VERSION,
            'score_percent': None,
            'assessment_coverage_percent': 0,
            'status_counts': {'PASS': 0, 'WARN': 0, 'FAIL': 0, 'INFO': 0, 'MANUAL': 1},
            'framework_metadata': {'cis_benchmarks': {'assessment': 'manual', 'compliance_claim': False}},
            'results': [{
                'control_id': '<img src=x onerror=alert(1)>',
                'title': '<script>title</script>',
                'category': 'Tests',
                'status': grc_audit.MANUAL,
                'detail': '<script>detail</script>',
                'mappings': {},
            }],
        }
        rendered = grc_audit.render_html(report)
        self.assertNotIn('<script>', rendered)
        self.assertNotIn('<img src=x', rendered)
        self.assertIn('&lt;script&gt;', rendered)


if __name__ == '__main__':
    unittest.main()