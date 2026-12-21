import unittest
from unittest.mock import patch

from core.domain_validator import normalize_domain
from modules.asset_inventory import build_asset_inventory, build_assessment_inventory
from modules.dns_analysis import analyze_dns
from modules.ip_classification import is_cloudflare_proxy_ip
from modules.subdomain_discovery import (
    detect_wildcard, query_records, resolve_certificate_hostnames,
    discover_subdomains, get_hostname_inventory,
)
import dns.exception
import dns.resolver
from modules.certificate_transparency import extract_certificate_hostnames
from modules.email_security import analyze_dmarc, analyze_spf
from modules.txt_intelligence import identify_indicators


class SubdomainInventoryTests(unittest.TestCase):
    def test_inventory_contains_200_unique_candidates(self):
        inventory = get_hostname_inventory()
        prefixes = [item["prefix"] for item in inventory]
        self.assertEqual(len(prefixes), 200)
        self.assertEqual(len(set(prefixes)), 200)
        self.assertIn("gitlab", prefixes)
        self.assertIn("vpnportal", prefixes)
        self.assertIn("prometheus", prefixes)


class DomainValidationTests(unittest.TestCase):
    def test_normalizes_domain(self):
        self.assertEqual(normalize_domain("  EXAMPLE.COM. "), "example.com")

    def test_rejects_url(self):
        with self.assertRaises(ValueError):
            normalize_domain("https://example.com")

    def test_rejects_single_label(self):
        with self.assertRaises(ValueError):
            normalize_domain("localhost")

    def test_rejects_invalid_label(self):
        with self.assertRaises(ValueError):
            normalize_domain("-example.com")


class AssetInventoryTests(unittest.TestCase):
    def test_merges_sources_and_deduplicates_hostname(self):
        inventory = build_asset_inventory(
            "example.com",
            pattern_results=[
                {
                    "hostname": "WWW.Example.com.",
                    "status": "Found",
                    "records": [{"type": "A", "value": "192.0.2.10"}],
                }
            ],
            ct_hostnames=["www.example.com", "portal.example.com"],
            ct_resolution_results=[
                {
                    "hostname": "portal.example.com",
                    "status": "Resolves",
                    "records": {"A": ["192.0.2.20"]},
                }
            ],
        )

        self.assertEqual(len(inventory), 2)
        www = next(x for x in inventory if x["hostname"] == "www.example.com")
        portal = next(x for x in inventory if x["hostname"] == "portal.example.com")

        self.assertEqual(
            www["discovery_sources"],
            ["Certificate Transparency", "Common DNS patterns"],
        )
        self.assertEqual(www["dns_status"], "Resolves")
        self.assertEqual(portal["dns_status"], "Resolves")
        self.assertIn("A: 192.0.2.20", portal["dns_records"])


    def test_assessment_inventory_consolidates_domain_and_hostname_reports(self):
        assessment = build_assessment_inventory(
            domain="example.com",
            dns_report=[{"record_type": "MX", "status": "Found", "value": "mail.example.com"}],
            txt_report={"domain": "example.com", "record_count": 1, "matched_count": 1,
                        "txt_records": [{"record_name": "example.com", "record": "ms=abc", "matched": True, "indicators": [{"name": "Microsoft"}]}]},
            email_report={"domain": "example.com", "spf": {"status": "Found", "records": ["v=spf1 -all"]},
                          "dmarc": {"status": "Found", "record": "v=DMARC1; p=reject"},
                          "dkim": {"status": "Not discovered", "discovered": []}},
            certificate_report={"certificate_hostname_records": [{"hostname": "www.example.com", "certificate_id": 7}]},
            pattern_results=[{"hostname": "vpn.example.com", "status": "Found", "records": [{"type": "A", "value": "192.0.2.8"}]}],
            ct_hostnames=["www.example.com"],
            ct_resolution_results=[{"hostname": "www.example.com", "status": "Resolves", "records": {"A": ["192.0.2.9"]}}],
        )

        self.assertEqual(assessment["domain_intelligence"]["dns_records"][0]["record_type"], "MX")
        self.assertEqual(assessment["technology_intelligence"]["matched_count"], 1)
        self.assertEqual(assessment["email_security"]["dmarc"]["status"], "Found")
        self.assertEqual(len(assessment["certificate_transparency"]["certificate_hostname_records"]), 1)
        self.assertEqual(len(assessment["hostname_inventory"]), 2)
        self.assertEqual(assessment["scan_completeness"], "Complete")

    def test_wildcard_match_is_not_reported_as_direct_resolution(self):
        inventory = build_asset_inventory(
            "example.com",
            pattern_results=[
                {
                    "hostname": "vpn.example.com",
                    "status": "Wildcard match",
                    "records": [{"type": "A", "value": "192.0.2.30"}],
                }
            ],
        )
        self.assertEqual(inventory[0]["dns_status"], "Wildcard-associated")


class CertificateTransparencyTests(unittest.TestCase):
    def test_extracts_only_in_scope_names_and_normalizes_wildcards(self):
        certificates = [{
            "id": 123,
            "common_name": "www.example.com",
            "name_value": "*.example.com\napi.example.com\nnotexample.com\nother.test",
            "issuer_name": "Example CA",
            "not_before": "2026-01-01",
            "not_after": "2027-01-01",
            "entry_timestamp": "2026-01-01",
        }]

        results = extract_certificate_hostnames(certificates, "example.com")
        hostnames = {item["hostname"] for item in results}

        self.assertEqual(hostnames, {"example.com", "www.example.com", "api.example.com"})
        wildcard = next(x for x in results if x["hostname"] == "example.com")
        self.assertTrue(wildcard["wildcard_certificate"])


class EmailSecurityTests(unittest.TestCase):
    @patch("modules.email_security.get_txt_records")
    def test_dmarc_parses_policy_and_reporting_tags(self, mock_records):
        mock_records.return_value = [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s"
        ]

        result = analyze_dmarc("example.com")

        self.assertEqual(result["status"], "Found")
        self.assertEqual(result["tags"]["p"], "reject")
        self.assertEqual(result["tags"]["adkim"], "s")
        self.assertTrue(any(
            item["title"] == "DMARC reject policy"
            for item in result["findings"]
        ))

    @patch("modules.email_security.get_txt_records")
    def test_spf_detects_hard_fail(self, mock_records):
        mock_records.return_value = ["v=spf1 ip4:192.0.2.0/24 -all"]

        result = analyze_spf("example.com")

        self.assertEqual(result["status"], "Found")
        self.assertTrue(any(
            item["title"] == "SPF hard-fail policy"
            for item in result["findings"]
        ))


class TechnologyIndicatorTests(unittest.TestCase):
    def test_detects_multiple_indicators(self):
        matches = identify_indicators(
            "v=spf1 include:spf.protection.outlook.com ms=abc duo_sso"
        )
        names = {item["name"] for item in matches}
        self.assertIn("Microsoft", names)
        self.assertIn("Cisco Duo", names)

    def test_unmatched_record_returns_empty_list(self):
        self.assertEqual(identify_indicators("some unrelated token"), [])


class DNSAnalysisErrorTests(unittest.TestCase):
    @patch("modules.dns_analysis.dns.resolver.Resolver")
    def test_classifies_common_dns_errors_without_aborting_scan(self, mock_resolver):
        resolver = mock_resolver.return_value
        outcomes = [
            dns.resolver.NXDOMAIN(),
            dns.resolver.NoAnswer(),
            dns.exception.Timeout(),
            dns.resolver.NoNameservers(),
            RuntimeError("unexpected failure"),
            RuntimeError("no CAA answer"),
        ]

        def resolve_side_effect(*args, **kwargs):
            outcome = outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        resolver.resolve.side_effect = resolve_side_effect
        results = analyze_dns("example.com")

        self.assertEqual(len(results), 6)
        self.assertEqual(results[0]["status"], "Domain does not exist")
        self.assertEqual(results[1]["status"], "No record")
        self.assertEqual(results[2]["status"], "Timeout")
        self.assertEqual(results[3]["status"], "DNS server unavailable")
        self.assertEqual(results[4]["status"], "Lookup error")
        self.assertEqual(results[4]["value"], "unexpected failure")


class CloudflareIPClassificationTests(unittest.TestCase):
    def test_recognizes_published_cloudflare_ipv4_and_ipv6_ranges(self):
        self.assertTrue(is_cloudflare_proxy_ip("104.16.1.2"))
        self.assertTrue(is_cloudflare_proxy_ip("2606:4700::1111"))

    def test_does_not_classify_unrelated_or_invalid_addresses(self):
        self.assertFalse(is_cloudflare_proxy_ip("192.0.2.10"))
        self.assertFalse(is_cloudflare_proxy_ip("not-an-ip"))

    @patch("modules.dns_analysis.dns.resolver.Resolver")
    def test_dns_analysis_annotates_cloudflare_addresses_and_preserves_raw_value(self, mock_resolver):
        resolver = mock_resolver.return_value

        class FakeAnswer:
            def __init__(self, values):
                self.rrset = object() if values else None
                self.values = values

            def __iter__(self):
                return iter([
                    type("Record", (), {"to_text": lambda self, value=value: value})()
                    for value in self.values
                ])

        def resolve(_domain, record_type, **_kwargs):
            if record_type == "A":
                return FakeAnswer(["104.16.1.2", "192.0.2.10"])
            if record_type == "AAAA":
                return FakeAnswer(["2606:4700::1111"])
            return FakeAnswer([])

        resolver.resolve.side_effect = resolve
        results = analyze_dns("example.com")
        a_record = next(item for item in results if item["record_type"] == "A")
        aaaa_record = next(item for item in results if item["record_type"] == "AAAA")

        self.assertIn("104.16.1.2 (Appears to be Cloudflare Proxy IP)", a_record["value"])
        self.assertIn("192.0.2.10", a_record["value"])
        self.assertEqual(a_record["raw_value"], "104.16.1.2; 192.0.2.10")
        self.assertEqual(a_record["cloudflare_proxy_ips"], ["104.16.1.2"])
        self.assertIn("2606:4700::1111 (Appears to be Cloudflare Proxy IP)", aaaa_record["value"])


class SubdomainDNSBehaviourTests(unittest.TestCase):
    @patch("modules.subdomain_discovery.time.sleep")
    @patch("modules.subdomain_discovery.query_records")
    def test_wildcard_requires_two_matching_nonempty_probe_answers(
        self, mock_query, _mock_sleep
    ):
        matching = {"A": ["192.0.2.10"]}
        mock_query.side_effect = [matching, matching, {"A": ["192.0.2.11"]}]

        result = detect_wildcard(
            "example.com", resolver=type("FakeResolver", (), {})()
        )

        self.assertTrue(result["detected"])
        self.assertEqual(result["records"], matching)
        self.assertEqual(mock_query.call_count, 3)

    @patch("modules.subdomain_discovery.time.sleep")
    @patch("modules.subdomain_discovery.query_records")
    @patch("modules.subdomain_discovery.get_hostname_inventory")
    @patch("modules.subdomain_discovery.detect_wildcard")
    def test_discovery_separates_wildcard_matches_from_direct_findings(
        self, mock_wildcard, mock_inventory, mock_query, _mock_sleep
    ):
        mock_wildcard.return_value = {
            "detected": True,
            "records": {"A": ["192.0.2.10"]},
        }
        mock_inventory.return_value = [
            {"prefix": "vpn", "category": "Remote Access & VPN"},
            {"prefix": "portal", "category": "Applications & APIs"},
            {"prefix": "missing", "category": "Web"},
        ]
        mock_query.side_effect = [
            {"A": ["192.0.2.10"]},
            {"A": ["192.0.2.20"]},
            {},
        ]

        results = discover_subdomains("example.com")

        self.assertEqual([item["status"] for item in results], [
            "Wildcard match", "Found", "Not found"
        ])
        self.assertTrue(results[0]["wildcard_match"])
        self.assertFalse(results[1]["wildcard_match"])

    def test_query_records_ignores_dns_lookup_errors(self):
        class FakeAnswer:
            rrset = object()
            def __iter__(self):
                return iter([type("Record", (), {"to_text": lambda self: "192.0.2.5"})()])

        class FakeResolver:
            def resolve(self, hostname, record_type, **kwargs):
                if record_type == "A":
                    return FakeAnswer()
                if record_type == "AAAA":
                    raise dns.exception.Timeout()
                raise dns.resolver.NXDOMAIN()

        self.assertEqual(
            query_records(FakeResolver(), "www.example.com"),
            {"A": ["192.0.2.5"]},
        )


class CertificateResolutionTests(unittest.TestCase):
    @patch("modules.subdomain_discovery.dns.resolver.Resolver")
    def test_resolution_records_addresses_and_nonresolving_hosts(self, mock_resolver):
        resolver = mock_resolver.return_value

        class FakeAnswer:
            def __init__(self, values):
                self.rrset = object() if values else None
                self.values = values
            def __iter__(self):
                return iter([
                    type("Record", (), {"to_text": lambda self, value=value: value})()
                    for value in self.values
                ])

        def resolve(hostname, record_type, **kwargs):
            if hostname == "www.example.com" and record_type == "A":
                return FakeAnswer(["192.0.2.15"])
            if hostname == "gone.example.com" and record_type == "A":
                raise dns.resolver.NXDOMAIN()
            return FakeAnswer([])

        resolver.resolve.side_effect = resolve
        results = resolve_certificate_hostnames([
            "WWW.Example.com.", "gone.example.com"
        ])

        by_hostname = {item["hostname"]: item for item in results}
        self.assertEqual(by_hostname["gone.example.com"]["status"], "Does not resolve")
        self.assertEqual(by_hostname["www.example.com"]["status"], "Resolves")
        self.assertEqual(
            by_hostname["www.example.com"]["records"]["A"], ["192.0.2.15"]
        )

    @patch("modules.subdomain_discovery.dns.resolver.Resolver")
    def test_resolution_reports_dns_errors_when_no_record_is_found(self, mock_resolver):
        mock_resolver.return_value.resolve.side_effect = dns.exception.Timeout()

        result = resolve_certificate_hostnames(["slow.example.com"])[0]

        self.assertEqual(result["status"], "DNS error")
        self.assertEqual(len(result["errors"]), 3)


class DiscoveryPipelineIntegrationTests(unittest.TestCase):
    @patch("modules.subdomain_discovery.dns.resolver.Resolver")
    def test_ct_hostnames_flow_through_resolution_into_asset_inventory(self, mock_resolver):
        # Certificate Transparency extraction is tested with representative public
        # certificate metadata; DNS resolution is fully mocked and makes no network calls.
        ct_records = [{
            "id": 456,
            "common_name": "api.example.com",
            "name_value": "api.example.com\nportal.example.com\noutside.test",
            "issuer_name": "Example CA",
            "not_before": "2026-01-01",
            "not_after": "2027-01-01",
            "entry_timestamp": "2026-01-01",
        }]
        ct_hostnames = sorted({
            item["hostname"]
            for item in extract_certificate_hostnames(ct_records, "example.com")
        })

        class FakeAnswer:
            def __init__(self, values):
                self.rrset = object() if values else None
                self.values = values
            def __iter__(self):
                return iter([
                    type("Record", (), {"to_text": lambda self, value=value: value})()
                    for value in self.values
                ])

        def resolve(hostname, record_type, **kwargs):
            if hostname == "api.example.com" and record_type == "A":
                return FakeAnswer(["192.0.2.40"])
            if hostname == "portal.example.com" and record_type == "A":
                return FakeAnswer(["192.0.2.41"])
            return FakeAnswer([])

        mock_resolver.return_value.resolve.side_effect = resolve
        resolution = resolve_certificate_hostnames(ct_hostnames)
        inventory = build_asset_inventory(
            "example.com",
            pattern_results=[{
                "hostname": "portal.example.com",
                "status": "Found",
                "records": [{"type": "A", "value": "192.0.2.41"}],
            }],
            ct_hostnames=ct_hostnames,
            ct_resolution_results=resolution,
        )

        self.assertEqual(
            [item["hostname"] for item in inventory],
            ["api.example.com", "portal.example.com"],
        )
        api = next(item for item in inventory if item["hostname"] == "api.example.com")
        portal = next(item for item in inventory if item["hostname"] == "portal.example.com")
        self.assertEqual(api["dns_status"], "Resolves")
        self.assertIn("Certificate Transparency", api["discovery_sources"])
        self.assertIn("Common DNS patterns", portal["discovery_sources"])
        self.assertIn("Certificate Transparency", portal["discovery_sources"])
        self.assertIn("A: 192.0.2.41", portal["dns_records"])


if __name__ == "__main__":
    unittest.main()
