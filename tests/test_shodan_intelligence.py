import json
import unittest
from unittest.mock import patch

from modules import shodan_intelligence as shodan
from modules.asset_inventory import build_assessment_inventory


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self.payload = payload
        self.headers = headers or {}
        self.closed = False

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=8192):
        if self.payload is not None:
            yield json.dumps(self.payload).encode("utf-8")

    def close(self):
        self.closed = True


class ShodanCollectionTests(unittest.TestCase):
    def test_collects_only_unique_public_ipv4_addresses(self):
        dns = [
            {"record_type": "A", "raw_value": "203.0.113.10"},
            {"record_type": "A", "raw_value": "8.8.8.8; 8.8.8.8"},
            {"record_type": "AAAA", "raw_value": "2606:4700:4700::1111"},
        ]
        # Documentation-only addresses are correctly excluded as non-global.
        assets = [
            {"dns_records": ["A: 1.1.1.1", "AAAA: 2606:4700:4700::1111"]},
            {"dns_records": ["A: 8.8.8.8"]},
        ]
        self.assertEqual(shodan.collect_public_ipv4s(dns, assets), ["1.1.1.1", "8.8.8.8"])

    def test_rejects_private_and_ipv6_addresses(self):
        self.assertIsNone(shodan._public_ipv4("192.168.1.1"))
        self.assertIsNone(shodan._public_ipv4("127.0.0.1"))
        self.assertIsNone(shodan._public_ipv4("2606:4700:4700::1111"))

    @patch("modules.shodan_intelligence._validate_service_endpoint")
    def test_normalizes_successful_response(self, validate_endpoint):
        payload = {
            "ip": "8.8.8.8",
            "ports": [443, 80, 443, -1, 70000, True],
            "hostnames": ["dns.example.test"],
            "cpes": ["cpe:/a:vendor:product"],
            "tags": ["cloud"],
            "vulns": ["CVE-2024-12345"],
        }
        response = FakeResponse(payload=payload)
        getter = lambda *args, **kwargs: response
        result = shodan._lookup_one("8.8.8.8", request_get=getter)
        self.assertEqual(result["status"], "Indexed")
        self.assertEqual(result["ports"], [80, 443])
        self.assertEqual(result["vulns"], ["CVE-2024-12345"])
        self.assertTrue(response.closed)

    @patch("modules.shodan_intelligence._validate_service_endpoint")
    def test_404_means_no_indexed_data(self, validate_endpoint):
        response = FakeResponse(status_code=404)
        result = shodan._lookup_one(
            "8.8.8.8", request_get=lambda *args, **kwargs: response
        )
        self.assertEqual(result["status"], "No indexed data")
        self.assertTrue(response.closed)

    @patch("modules.shodan_intelligence._validate_service_endpoint")
    def test_redirect_is_rejected(self, validate_endpoint):
        response = FakeResponse(status_code=302)
        with self.assertRaisesRegex(ValueError, "redirect was blocked"):
            shodan._lookup_one(
                "8.8.8.8", request_get=lambda *args, **kwargs: response
            )
        self.assertTrue(response.closed)

    @patch("modules.shodan_intelligence._validate_service_endpoint")
    def test_response_ip_must_match_request(self, validate_endpoint):
        response = FakeResponse(payload={"ip": "1.1.1.1"})
        with self.assertRaisesRegex(ValueError, "did not match"):
            shodan._lookup_one(
                "8.8.8.8", request_get=lambda *args, **kwargs: response
            )

    @patch("modules.shodan_intelligence._validate_service_endpoint")
    def test_limits_lookups_and_never_queries_non_public_addresses(self, validate_endpoint):
        dns = [{"record_type": "A", "raw_value": "8.8.8.8; 1.1.1.1; 192.168.1.1"}]
        response_payloads = {
            ip: {"ip": ip, "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []}
            for ip in ("8.8.8.8", "1.1.1.1")
        }
        def getter(url, **kwargs):
            ip = url.rsplit("/", 1)[-1]
            return FakeResponse(payload=response_payloads[ip])
        report = shodan.analyze_shodan_assets(
            dns_report=dns, request_get=getter, max_lookups=1
        )
        self.assertEqual(report["ips_queried"], 1)
        self.assertEqual(report["ips_not_queried_limit"], 1)
        self.assertEqual(report["results"][0]["ip"], "1.1.1.1")

    def test_optional_shodan_module_does_not_make_core_assessment_partial(self):
        assessment = build_assessment_inventory(
            domain="example.test",
            dns_report=[],
            txt_report={},
            email_report={},
            certificate_report={},
            pattern_results=[],
            shodan_report=None,
        )
        self.assertEqual(assessment["module_status"]["shodan_intelligence"], "Not run")
        self.assertEqual(assessment["scan_completeness"], "Complete")


if __name__ == "__main__":
    unittest.main()
