import unittest
from unittest.mock import patch

from modules import certificate_transparency as ct


class CertSpotterFallbackTests(unittest.TestCase):
    @patch("modules.certificate_transparency._query_certspotter")
    @patch("modules.certificate_transparency._request_json")
    def test_falls_back_to_certspotter_after_crtsh_provider_errors(
        self, mock_request_json, mock_fallback
    ):
        mock_request_json.side_effect = [RuntimeError("HTTP 502 after 3 attempts"), RuntimeError("HTTP 502 after 3 attempts")]
        mock_fallback.return_value = ([{
            "id": "issuance-1",
            "common_name": "",
            "name_value": "www.example.test\\napi.example.test",
            "issuer_name": "Example CA",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "entry_timestamp": "2026-01-01T00:00:00Z",
            "source": "Cert Spotter",
        }], [])

        records, errors = ct.query_certificates("example.test", max_retries=0)

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["source"], "Cert Spotter")
        self.assertEqual(len(errors), 2)
        mock_fallback.assert_called_once_with("example.test", max_retries=0)

    @patch("modules.certificate_transparency._request_json")
    def test_certspotter_maps_issuance_data_and_requests_subdomains(self, mock_request_json):
        mock_request_json.side_effect = [[{
            "id": "issuance-123",
            "dns_names": ["example.test", "www.example.test", "*.example.test"],
            "issuer": {"friendly_name": "Example Public CA", "name": "CN=Example CA"},
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "discovered_at": "2026-01-02T00:00:00Z",
            "cert_sha256": "abc123",
        }], []]

        records, errors = ct._query_certspotter("example.test", max_retries=0)

        self.assertEqual(errors, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["source"], "Cert Spotter")
        self.assertIn("www.example.test", records[0]["name_value"])
        self.assertEqual(records[0]["issuer_name"], "Example Public CA")
        params = mock_request_json.call_args.args[1]
        self.assertEqual(params["domain"], "example.test")
        self.assertEqual(params["include_subdomains"], "true")
        self.assertEqual(params["match_wildcards"], "true")
        self.assertIn("dns_names", params["expand"])

    @patch("modules.certificate_transparency._request_json")
    def test_certspotter_pagination_is_bounded(self, mock_request_json):
        mock_request_json.side_effect = [
            [{"id": "id-1", "dns_names": ["www1.example.test"]}],
            [{"id": "id-2", "dns_names": ["www2.example.test"]}],
        ]
        original_limit = ct.MAX_CERTSPOTTER_PAGES
        try:
            ct.MAX_CERTSPOTTER_PAGES = 2
            records, errors = ct._query_certspotter("example.test", max_retries=0)
        finally:
            ct.MAX_CERTSPOTTER_PAGES = original_limit

        self.assertEqual(mock_request_json.call_count, 2)
        self.assertEqual(len(records), 2)
        self.assertTrue(any("pagination capped" in error for error in errors))

    def test_certspotter_results_flow_into_hostnames_with_source_attribution(self):
        certs = [{
            "id": "issuance-9",
            "common_name": "",
            "name_value": "www.example.test\\n*.example.test",
            "issuer_name": "Example CA",
            "not_before": "2026-01-01",
            "not_after": "2027-01-01",
            "entry_timestamp": "2026-01-02",
            "source": "Cert Spotter",
        }]
        hostnames = ct.extract_certificate_hostnames(certs, "example.test")
        self.assertTrue(hostnames)
        self.assertTrue(all(item["source"] == "Cert Spotter" for item in hostnames))


if __name__ == "__main__":
    unittest.main()
