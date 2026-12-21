import json
import unittest

from modules.reporting import (
    build_report_data,
    render_html_report,
    render_json_report,
)


class ReportingTests(unittest.TestCase):
    def sample_assessment(self):
        return {
            "target": "example.com",
            "scan_completeness": "Partial",
            "module_status": {
                "dns_intelligence": "Completed",
                "technology_intelligence": "Completed",
                "email_security": "Not run",
                "certificate_transparency": "Not run",
                "subdomain_discovery": "Not run",
            },
            "domain_intelligence": {
                "dns_records": [
                    {"record_type": "MX", "status": "Found", "value": "mail.example.com"}
                ]
            },
            "technology_intelligence": {
                "record_count": 1,
                "matched_count": 1,
                "txt_records": [{
                    "record_name": "example.com",
                    "record": "ms=verification-token",
                    "matched": True,
                    "indicators": [{"name": "Microsoft"}],
                }],
            },
            "email_security": {
                "spf": None,
                "dmarc": None,
                "dkim": None,
            },
            "certificate_transparency": {
                "unique_hostname_count": 0,
                "certificate_hostname_records": [],
            },
            "hostname_inventory": [{
                "hostname": "mail.example.com",
                "discovery_sources": ["Common DNS patterns"],
                "dns_status": "Resolves",
                "dns_records": ["A: 192.0.2.10"],
            }],
        }

    def test_report_data_summarizes_partial_assessment(self):
        report = build_report_data(
            self.sample_assessment(),
            generated_at="2026-12-04T12:00:00+00:00",
        )
        self.assertEqual(report["scan_completeness"], "Partial")
        self.assertEqual(report["executive_summary"]["modules_completed"], 2)
        self.assertEqual(report["executive_summary"]["modules_total"], 5)
        self.assertEqual(report["executive_summary"]["discovered_hostnames"], 1)

    def test_json_export_preserves_raw_evidence(self):
        report = build_report_data(self.sample_assessment())
        exported = json.loads(render_json_report(report))
        txt = exported["assessment"]["technology_intelligence"]["txt_records"][0]
        self.assertEqual(txt["record"], "ms=verification-token")
        self.assertEqual(txt["record_name"], "example.com")

    def test_html_contains_all_report_sections_and_evidence(self):
        assessment = self.sample_assessment()
        assessment["certificate_transparency"]["provider_status"] = {
            "crt.sh": "Error", "Cert Spotter": "Success"
        }
        assessment["certificate_transparency"]["certificate_hostname_records"] = [{
            "hostname": "mail.example.com", "issuer": "Example CA",
            "not_before": "2026-01-01", "not_after": "2027-01-01",
            "source": "Cert Spotter",
        }]
        report = build_report_data(assessment)
        html = render_html_report(report)
        for section in (
            "Executive Summary",
            "Domain &amp; DNS Intelligence",
            "Technology Intelligence",
            "Email Security",
            "Certificate Transparency Evidence",
            "Discovered Hostname Inventory",
            "Scope, Methodology &amp; Limitations",
        ):
            self.assertIn(section, html)
        self.assertIn("ms=verification-token", html)
        self.assertIn("mail.example.com", html)
        self.assertIn("Cert Spotter", html)
        self.assertIn("crt.sh: Error", html)

    def test_html_tables_are_resizable_independently_and_persist_widths(self):
        assessment = self.sample_assessment()
        assessment["certificate_transparency"]["certificate_hostname_records"] = [{
            "hostname": "mail.example.com", "issuer": "Example CA",
            "not_before": "2026-01-01", "not_after": "2027-01-01",
        }]
        assessment["shodan_intelligence"] = {
            "results": [{
                "ip": "192.0.2.10", "ports": [443], "hostnames": [],
                "cpes": [], "tags": [], "vulns": [], "status": "Found",
            }]
        }
        html = render_html_report(build_report_data(assessment))
        for table_id in (
            "module-status-table", "dns-records-table", "registration-table",
            "txt-intelligence-table", "email-security-table", "certificate-table",
            "asset-inventory-table", "shodan-table",
        ):
            self.assertIn(f'id="{table_id}" data-resizable-table="true"', html)
        self.assertIn("column-resizer", html)
        self.assertIn("MIN_COLUMN_WIDTH = 72", html)
        self.assertIn("localStorage.setItem(tableKey", html)
        self.assertIn("localStorage.getItem(tableKey", html)
        self.assertIn("overflow-x: auto", html)
        self.assertIn("table-layout: fixed", html)


    def test_all_populated_registration_fields_are_preserved_in_json_and_html(self):
        assessment = self.sample_assessment()
        assessment["domain_intelligence"]["registration"] = {
            "status": "Retrieved with warnings",
            "registrar_name": "Example Registrar",
            "registration_date": "2020-01-02",
            "registrant_contact": {
                "name": "Example Registrant",
                "email": "registrant@example.test",
                "organization": "Example Org",
                "mailing_address": "123 Example Street",
                "phone": "+1-555-0100",
            },
            "technical_contact": {"email": "tech@example.test"},
            "registrar_contact": {"email": "contact@registrar.example.test"},
            "registrar_abuse_contact": {"email": "abuse@registrar.example.test"},
            "source_status": [{"source": "Registry RDAP", "status": "Retrieved"}],
            "all_vcard_contacts": [{
                "name": "Additional Contact", "emails": ["additional@example.test"],
                "roles": ["abuse"], "source": "Related RDAP",
            }],
            "other_info_found_but_not_matched": [{
                "organization": "Unmatched Org", "email": "unmatched@example.test",
            }],
            "supplementary_source_data": [{"source": "Registry RDAP", "links": ["https://rdap.example.test/domain/example.test"]}],
            "dnssec": {"delegation_status": "Signed", "ds_records": ["12345 13 2 ABCDEF"]},
            "errors": [],
        }
        report = build_report_data(assessment)
        exported = json.loads(render_json_report(report))
        registration = exported["assessment"]["domain_intelligence"]["registration"]
        self.assertEqual(registration["technical_contact"]["email"], "tech@example.test")
        self.assertEqual(registration["registrar_contact"]["email"], "contact@registrar.example.test")
        self.assertEqual(registration["all_vcard_contacts"][0]["emails"], ["additional@example.test"])
        html = render_html_report(report)
        for value in (
            "Example Registrar", "Example Registrant", "registrant@example.test",
            "tech@example.test", "contact@registrar.example.test",
            "abuse@registrar.example.test", "additional@example.test",
            "unmatched@example.test", "Unmatched Org", "123 Example Street",
            "Registry RDAP", "Signed", "12345 13 2 ABCDEF",
        ):
            self.assertIn(value, html)

    def test_html_escapes_untrusted_record_content(self):
        assessment = self.sample_assessment()
        assessment["technology_intelligence"]["txt_records"][0]["record"] = "<script>alert(1)</script>"
        html = render_html_report(build_report_data(assessment))
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_lookup_errors_are_visible_and_make_report_partial(self):
        assessment = self.sample_assessment()
        assessment["scan_completeness"] = "Complete"
        assessment["certificate_transparency"] = {
            "errors": ["Certificate search timed out for query: example.com"],
            "certificate_hostname_records": [],
        }
        report = build_report_data(assessment)
        self.assertEqual(report["scan_completeness"], "Partial")
        self.assertTrue(report["operational_notes"])
        html = render_html_report(report)
        self.assertIn("Certificate search timed out", html)
        self.assertIn("Operational Notes", html)

    def test_wildcard_associated_assets_are_excluded_from_report_and_summary(self):
        assessment = self.sample_assessment()
        assessment["hostname_inventory"].extend([
            {
                "hostname": "random.example.com",
                "discovery_sources": ["Common DNS patterns"],
                "dns_status": "Wildcard-associated",
                "dns_records": ["A: 192.0.2.20"],
            },
            {
                "hostname": "portal.example.com",
                "discovery_sources": ["Certificate Transparency"],
                "dns_status": "Resolves",
                "dns_records": ["A: 192.0.2.30"],
            },
        ])
        report = build_report_data(assessment)
        self.assertEqual(report["executive_summary"]["discovered_hostnames"], 2)
        names = [item["hostname"] for item in report["assessment"]["hostname_inventory"]]
        self.assertNotIn("random.example.com", names)
        self.assertIn("portal.example.com", names)
        # Filtering the report must not mutate the live assessment supplied by the caller.
        self.assertEqual(len(assessment["hostname_inventory"]), 3)

    def test_wildcard_associated_assets_are_absent_from_html_and_json_exports(self):
        assessment = self.sample_assessment()
        assessment["hostname_inventory"].append({
            "hostname": "wildcard.example.com",
            "discovery_sources": ["Common DNS patterns"],
            "dns_status": "Wildcard-associated",
            "dns_records": ["A: 192.0.2.99"],
        })
        report = build_report_data(assessment)
        html = render_html_report(report)
        exported = json.loads(render_json_report(report))
        self.assertNotIn("wildcard.example.com", html)
        self.assertNotIn("wildcard.example.com", json.dumps(exported))

    def test_wildcard_status_matching_is_case_insensitive(self):
        assessment = self.sample_assessment()
        assessment["hostname_inventory"].append({
            "hostname": "wildcard2.example.com",
            "discovery_sources": ["Common DNS patterns"],
            "dns_status": "WILDCARD-ASSOCIATED",
            "dns_records": [],
        })
        report = build_report_data(assessment)
        self.assertEqual(report["executive_summary"]["discovered_hostnames"], 1)

    def test_report_lists_methodology_limitations(self):
        report = build_report_data(self.sample_assessment())
        self.assertTrue(any("common selectors" in item for item in report["limitations"]))
        self.assertTrue(any("does not perform exploitation" in item for item in report["limitations"]))


if __name__ == "__main__":
    unittest.main()
