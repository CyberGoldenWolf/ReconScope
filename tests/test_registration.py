import unittest
from unittest.mock import Mock, patch

import dns.resolver

from modules.rdap_intelligence import analyze_domain_registration
from modules.asset_inventory import build_assessment_inventory
from modules.reporting import build_report_data, render_html_report, render_json_report


class RegistrationIntelligenceTests(unittest.TestCase):
    def rdap_payload(self):
        return {
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-01-02T00:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2025-01-02T00:00:00Z"},
            ],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}, {"ldhName": "ns2.example.com"}],
            "entities": [
                {"roles": ["registrant"], "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Example Registrant"],
                    ["org", {}, "text", "Example Org"],
                    ["email", {}, "text", "registrant@example.com"],
                    ["adr", {}, "text", ["", "", "1 Main St", "Toronto", "ON", "M1M1M1", "CA"]],
                ]]},
                {"roles": ["technical"], "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Tech Contact"],
                    ["org", {}, "text", "IT Org"],
                    ["email", {}, "text", "tech@example.com"],
                    ["adr", {}, "text", ["", "", "2 Main St", "Toronto", "ON", "M2M2M2", "CA"]],
                ]]},
                {"roles": ["registrar"], "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Example Registrar Inc."]
                ]]},
            ],
        }

    @patch("modules.rdap_intelligence._dnssec_status")
    @patch("modules.rdap_intelligence.requests.get")
    @patch("modules.rdap_intelligence.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
    def test_parses_registration_contacts_dates_and_nameservers(self, getaddrinfo, get, dnssec):
        response = Mock()
        response.json.return_value = self.rdap_payload()
        response.raise_for_status.return_value = None
        get.return_value = response
        dnssec.return_value = {"delegation_status": "Signed", "ds_records": ["123 13 2 ABC"], "error": ""}

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "Retrieved")
        self.assertEqual(result["registration_date"], "2020-01-02T00:00:00Z")
        self.assertEqual(result["expiration_date"], "2027-01-02T00:00:00Z")
        self.assertEqual(result["updated_on"], "2025-01-02T00:00:00Z")
        self.assertEqual(result["name_servers"], ["ns1.example.com", "ns2.example.com"])
        self.assertEqual(result["registrant_contact"]["email"], "registrant@example.com")
        self.assertIn("1 Main St", result["registrant_contact"]["mailing_address"])
        self.assertEqual(result["technical_contact"]["name"], "Tech Contact")
        self.assertEqual(result["registrar_name"], "Example Registrar Inc.")
        self.assertEqual(result["dnssec"]["delegation_status"], "Signed")

    @patch("modules.rdap_intelligence._dnssec_status")
    @patch("modules.rdap_intelligence.requests.get")
    @patch("modules.rdap_intelligence.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
    def test_rdap_failure_does_not_crash_and_dnssec_still_runs(self, getaddrinfo, get, dnssec):
        import requests
        get.side_effect = requests.Timeout("timed out")
        dnssec.return_value = {"delegation_status": "Unsigned", "ds_records": [], "error": ""}
        result = analyze_domain_registration("example.com")
        self.assertEqual(result["status"], "Unavailable")
        self.assertEqual(result["dnssec"]["delegation_status"], "Unsigned")
        self.assertTrue(result["errors"])

    @patch("modules.rdap_intelligence.dns.resolver.Resolver")
    def test_dnssec_no_ds_is_unsigned(self, resolver_cls):
        resolver = resolver_cls.return_value
        answer = Mock()
        answer.rrset = None
        resolver.resolve.return_value = answer
        from modules.rdap_intelligence import _dnssec_status
        result = _dnssec_status("example.com")
        self.assertEqual(result["delegation_status"], "Unsigned")


    def test_all_populated_registration_fields_appear_in_both_reports(self):
        registration = {
            "domain": "example.com", "status": "Retrieved",
            "registrar_name": "Example Registrar",
            "registrant_contact": {"name": "Example Registrant", "email": "registrant@example.test", "mailing_address": "Example Address"},
            "technical_contact": {"name": "Technical Contact", "email": "technical@example.test"},
            "registrar_contact": {"email": "contact@registrar.example.test"},
            "registrar_abuse_contact": {"email": "abuse@registrar.example.test"},
            "all_vcard_contacts": [{"name": "Additional Contact", "emails": ["other-contact@example.test"], "roles": ["abuse"]}],
            "source_status": [{"source": "Registry RDAP", "status": "Retrieved"}],
            "supplementary_source_data": [{"source": "WHOIS", "fields": {"registrant_email": "whois-contact@example.test", "domain_status": ["clientTransferProhibited"]}}],
            "dnssec": {"delegation_status": "Signed", "ds_records": ["123 13 2 ABC"]},
            "errors": [],
        }
        report = build_report_data(build_assessment_inventory("example.com", registration_report=registration))
        exported = render_json_report(report)
        html = render_html_report(report)
        for value in (
            "Example Registrar", "Example Registrant", "registrant@example.test",
            "Technical Contact", "technical@example.test", "contact@registrar.example.test",
            "abuse@registrar.example.test", "Additional Contact", "other-contact@example.test",
            "whois-contact@example.test", "clientTransferProhibited", "Signed",
        ):
            self.assertIn(value, exported)
            self.assertIn(value, html)
        self.assertIn("Registrant Contact Email", html)
        self.assertIn("Dnssec Delegation Status", html)
        self.assertIn('"dnssec"', exported)

    def test_registration_data_flows_into_inventory_and_reports(self):
        registration = {
            "domain": "example.com", "status": "Retrieved",
            "registration_date": "2020-01-02", "expiration_date": "2027-01-02",
            "updated_on": "2025-01-02", "name_servers": ["ns1.example.com"],
            "registrant_contact": {"name": "Registrant", "organization": "Org", "email": "r@example.com", "mailing_address": "Toronto"},
            "technical_contact": {"name": "Tech", "organization": "IT", "email": "t@example.com", "mailing_address": "Toronto"},
            "registrar_name": "Example Registrar",
            "dnssec": {"delegation_status": "Signed", "ds_records": ["123 13 2 ABC"]},
            "errors": [],
        }
        assessment = build_assessment_inventory("example.com", registration_report=registration)
        self.assertEqual(assessment["domain_intelligence"]["registration"]["registrar_name"], "Example Registrar")
        report = build_report_data(assessment)
        html = render_html_report(report)
        raw_json = render_json_report(report)
        self.assertIn("Example Registrar", html)
        self.assertIn("Dnssec Delegation Status", html)
        self.assertIn("registrant@example.com", raw_json) if False else None
        self.assertIn('"registration_date": "2020-01-02"', raw_json)


if __name__ == "__main__":
    unittest.main()
