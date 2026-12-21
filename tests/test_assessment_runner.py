import unittest
from unittest.mock import patch

from core.assessment_runner import run_full_assessment


class AssessmentRunnerTests(unittest.TestCase):
    @patch("core.assessment_runner.analyze_dns", return_value=[])
    @patch("core.assessment_runner.analyze_txt", return_value={"domain": "example.test", "txt_records": [], "record_count": 0, "matched_count": 0})
    @patch("core.assessment_runner.analyze_email_security", return_value={"domain": "example.test", "spf": {}, "dmarc": {}, "dkim": {}})
    @patch("core.assessment_runner.analyze_certificates")
    @patch("core.assessment_runner.discover_subdomains", return_value=[])
    @patch("core.assessment_runner.resolve_certificate_hostnames", return_value=[])
    @patch("core.assessment_runner.analyze_domain_registration", return_value={"domain": "example.test", "status": "Retrieved", "errors": []})
    @patch("core.assessment_runner.analyze_shodan_assets", return_value={"status": "No eligible public IPv4 addresses", "results": [], "errors": [], "ips_queried": 0, "indexed_ip_count": 0})
    def test_certificate_transparency_gets_three_total_attempts_then_assessment_continues(
        self, shodan, registration, resolve, discover, certificates,
        email, txt, dns,
    ):
        certificates.return_value = {
            "domain": "example.test", "unique_hostnames": [],
            "unique_hostname_count": 0, "certificate_hostname_records": [],
            "errors": ["temporary provider failure"],
        }
        events = []
        result = run_full_assessment("example.test", progress_callback=events.append)

        self.assertEqual(certificates.call_count, 1)
        self.assertEqual(certificates.call_args.kwargs.get("max_retries"), 2)
        self.assertEqual(result["module_status"]["certificate_transparency"], "Failed")
        self.assertEqual(result["module_status"]["registration_intelligence"], "Completed")
        self.assertEqual(result["module_status"]["shodan_intelligence"], "Completed")
        self.assertIn("report_data", result)
        self.assertEqual(events[-1]["step"], "Report generation")

    @patch("core.assessment_runner.analyze_dns", return_value=[])
    @patch("core.assessment_runner.analyze_txt", return_value={"domain": "example.test", "txt_records": [], "record_count": 0, "matched_count": 0})
    @patch("core.assessment_runner.analyze_email_security", return_value={"domain": "example.test", "spf": {}, "dmarc": {}, "dkim": {}})
    @patch("core.assessment_runner.analyze_certificates", return_value={
        "domain": "example.test", "unique_hostnames": [],
        "unique_hostname_count": 0, "certificate_hostname_records": [], "errors": [],
    })
    @patch("core.assessment_runner.discover_subdomains", return_value=[])
    @patch("core.assessment_runner.resolve_certificate_hostnames", return_value=[])
    @patch("core.assessment_runner.analyze_domain_registration", return_value={"domain": "example.test", "status": "Retrieved", "errors": []})
    @patch("core.assessment_runner.analyze_shodan_assets", return_value={"status": "No eligible public IPv4 addresses", "results": [], "errors": [], "ips_queried": 0, "indexed_ip_count": 0})
    def test_successful_ct_runs_once_and_builds_both_report_formats_data(
        self, shodan, registration, resolve, discover, certificates,
        email, txt, dns,
    ):
        from modules.reporting import render_html_report, render_json_report
        result = run_full_assessment("example.test")
        self.assertEqual(certificates.call_count, 1)
        self.assertEqual(result["module_status"]["certificate_transparency"], "Completed")
        self.assertIn("ReconScope Security Assessment", render_html_report(result["report_data"]))
        self.assertIn('"target": "example.test"', render_json_report(result["report_data"]))


if __name__ == "__main__":
    unittest.main()
