import unittest
from unittest.mock import patch

from modules import rdap_intelligence as rdap


class FakeWhoisRecord(dict):
    pass


class RegistrationSourceTests(unittest.TestCase):
    def test_related_registrar_rdap_link_is_discovered(self):
        payload = {
            "links": [
                {"rel": "self", "href": "https://rdap.verisign.com/com/v1/domain/example.test", "type": "application/rdap+json"},
                {"rel": "related", "href": "https://rdap.example-registrar.test/rdap/domain/EXAMPLE.TEST", "type": "application/rdap+json"},
                {"rel": "related", "href": "http://unsafe.example/rdap/domain/example.test", "type": "application/rdap+json"},
                {"rel": "related", "href": "https://example.test/rdap/domain/other.test", "type": "application/rdap+json"},
            ]
        }
        self.assertEqual(
            rdap._rdap_related_urls(payload, "example.test"),
            ["https://rdap.example-registrar.test/rdap/domain/EXAMPLE.TEST"],
        )

    def test_related_link_requires_exact_domain_path_and_rdap_media_type(self):
        payload = {
            "links": [
                {
                    "rel": "related",
                    "href": "https://rdap.registrar.test/rdap/domain/EXAMPLE.TEST",
                    "type": "application/rdap+json",
                },
                {
                    "rel": "related",
                    "href": "https://example.test/rdap/domain/other.test",
                    "type": "application/rdap+json",
                },
                {
                    "rel": "related",
                    "href": "https://rdap.registrar.test/rdap/domain/other.test?target=example.test",
                    "type": "application/rdap+json",
                },
                {
                    "rel": "related",
                    "href": "https://rdap.registrar.test/rdap/domain/example.test",
                    "type": "text/html",
                },
                {
                    "rel": "related",
                    "href": "http://rdap.registrar.test/rdap/domain/example.test",
                    "type": "application/rdap+json",
                },
            ]
        }
        self.assertEqual(
            rdap._rdap_related_urls(payload, "example.test"),
            ["https://rdap.registrar.test/rdap/domain/EXAMPLE.TEST"],
        )

    def test_related_link_deduplicates_exact_endpoint(self):
        endpoint = "https://rdap.registrar.test/rdap/domain/example.test"
        payload = {
            "links": [
                {"rel": "related", "href": endpoint, "type": "application/rdap+json"},
                {"rel": "alternate", "href": endpoint, "type": "application/rdap+json"},
            ]
        }
        self.assertEqual(rdap._rdap_related_urls(payload, "example.test"), [endpoint])

    def test_whois_contacts_are_retained_with_source_and_not_overwritten(self):
        result = {
            "registrant_contact": {"name": "From RDAP", "email": "", "emails": [], "organization": "", "mailing_address": "", "addresses": [], "phones": [], "phone": "", "fax": ""},
            "technical_contact": {}, "registrar_name": "", "registration_date": "", "expiration_date": "", "updated_on": "", "name_servers": [],
            "source_contacts": [], "source_status": [], "supplementary_source_data": [],
            "all_vcard_contacts": [], "other_info_found_but_not_matched": [], "errors": [],
        }
        record = FakeWhoisRecord({
            "registrant_name": "Public Registrant",
            "registrant_email": ["contact@example.test", "security@example.test"],
            "registrant_phone": "+1.555.0100",
            "tech_name": "Technical Person",
            "tech_email": "tech@example.test",
            "registrar": "Example Registrar",
        })
        with patch.object(rdap, "whois_client") as whois:
            whois.whois.return_value = record
            rdap._collect_whois_supplement("example.test", result)
        self.assertEqual(result["registrant_contact"]["name"], "From RDAP")
        self.assertEqual(result["registrar_name"], "Example Registrar")
        self.assertEqual(len(result["source_contacts"]), 2)
        self.assertEqual(result["source_contacts"][0]["emails"], ["contact@example.test", "security@example.test"])
        self.assertEqual(result["source_contacts"][0]["source"], "WHOIS")
        self.assertEqual(len(result["other_info_found_but_not_matched"]), 2)
        self.assertEqual(result["source_status"][0]["status"], "Retrieved")

    def test_safe_rdap_get_rejects_private_or_non_global_destination(self):
        with patch.object(rdap.socket, "getaddrinfo", return_value=[
            (2, 1, 6, "", ("127.0.0.1", 443))
        ]):
            with self.assertRaises(ValueError):
                rdap._safe_rdap_get("https://rdap.registrar.test/rdap/domain/example.test")

    def test_safe_rdap_get_validates_redirect_before_following(self):
        redirect = type("Response", (), {
            "status_code": 302,
            "headers": {"Location": "https://127.0.0.1/private"},
        })()
        with patch.object(rdap.socket, "getaddrinfo", return_value=[
            (2, 1, 6, "", ("93.184.216.34", 443))
        ]), patch.object(rdap.requests, "get", return_value=redirect) as get:
            with self.assertRaises(ValueError):
                rdap._safe_rdap_get("https://rdap.registrar.test/rdap/domain/example.test")
        self.assertEqual(get.call_count, 1)
        self.assertFalse(get.call_args.kwargs["allow_redirects"])

    def test_safe_rdap_get_rejects_http_and_nonstandard_ports(self):
        with self.assertRaises(ValueError):
            rdap._safe_rdap_get("http://rdap.registrar.test/rdap/domain/example.test")
        with self.assertRaises(ValueError):
            rdap._safe_rdap_get("https://rdap.registrar.test:8443/rdap/domain/example.test")


if __name__ == "__main__":
    unittest.main()
