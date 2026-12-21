import unittest
from unittest.mock import patch

import requests

from modules import certificate_transparency as ct


class FakeResponse:
    def __init__(self, status_code=200, headers=None, chunks=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._chunks = chunks if chunks is not None else [b"[]"]
        self.closed = False

    def iter_content(self, chunk_size=65536):
        return iter(self._chunks)

    def raise_for_status(self):
        if self.status_code >= 400:
            error = requests.HTTPError("upstream error")
            error.response = self
            raise error

    def close(self):
        self.closed = True


class CertificateTransparencyHTTPTests(unittest.TestCase):
    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_safe_request_disables_automatic_redirects(self, mock_get, mock_dns):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        response = FakeResponse(chunks=[b'[{"id":1}]'])
        mock_get.return_value = response

        result = ct._safe_ct_get(ct.CRT_SH_URL, params={"q": "example.test"})

        self.assertEqual(result._reconscope_content, b'[{"id":1}]')
        self.assertFalse(mock_get.call_args.kwargs["allow_redirects"])
        self.assertTrue(mock_get.call_args.kwargs["stream"])
        self.assertEqual(mock_get.call_args.kwargs["timeout"], (10, 60))
        self.assertTrue(response.closed)


    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_certificate_queries_use_extended_connect_and_read_timeouts(
        self, mock_get, mock_dns
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        mock_get.return_value = FakeResponse(chunks=[b"[]"])

        ct.query_certificates("example.test", max_retries=0, use_fallback=False)

        self.assertEqual(mock_get.call_count, 2)
        self.assertTrue(
            all(call.kwargs["timeout"] == (10, 60) for call in mock_get.call_args_list)
        )

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_cross_host_redirect_is_rejected_before_following(self, mock_get, mock_dns):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        mock_get.return_value = FakeResponse(
            status_code=302,
            headers={"Location": "https://internal.example.test/private"},
        )

        with self.assertRaisesRegex(ValueError, "unapproved host"):
            ct._safe_ct_get(ct.CRT_SH_URL)

        self.assertEqual(mock_get.call_count, 1)

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_non_public_service_address_is_rejected(self, mock_get, mock_dns):
        mock_dns.return_value = [(None, None, None, None, ("127.0.0.1", 443))]

        with self.assertRaisesRegex(ValueError, "non-public"):
            ct._safe_ct_get(ct.CRT_SH_URL)

        mock_get.assert_not_called()

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_oversized_response_is_rejected(self, mock_get, mock_dns):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        mock_get.return_value = FakeResponse(
            headers={"Content-Length": str(ct.MAX_RESPONSE_BYTES + 1)}
        )

        with self.assertRaisesRegex(ValueError, "size limit"):
            ct._safe_ct_get(ct.CRT_SH_URL)

        self.assertTrue(mock_get.return_value.closed)

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_streamed_response_limit_is_enforced_without_content_length(
        self, mock_get, mock_dns
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        mock_get.return_value = FakeResponse(
            chunks=[b"x" * (ct.MAX_RESPONSE_BYTES // 2),
                    b"x" * (ct.MAX_RESPONSE_BYTES // 2 + 1)]
        )

        with self.assertRaisesRegex(ValueError, "size limit"):
            ct._safe_ct_get(ct.CRT_SH_URL)

        self.assertTrue(mock_get.return_value.closed)

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_query_reports_bad_json_without_crashing(self, mock_get, mock_dns):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        mock_get.return_value = FakeResponse(chunks=[b"not-json"])

        results, errors = ct.query_certificates("example.test", use_fallback=False)

        self.assertEqual(results, [])
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("JSONDecodeError" in error for error in errors))

    @patch("modules.certificate_transparency.time.sleep")
    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_http_429_retries_only_the_failed_query_and_honours_retry_after(
        self, mock_get, mock_dns, mock_sleep
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        rate_limited = FakeResponse(status_code=429, headers={"Retry-After": "3"})
        successful = FakeResponse(chunks=[b'[{"id":1}]'])
        mock_get.side_effect = [rate_limited, successful, successful]

        results, errors = ct.query_certificates("example.test", max_retries=2, use_fallback=False)

        self.assertEqual(len(results), 1)
        self.assertEqual(errors, [])
        self.assertEqual(mock_get.call_count, 3)
        mock_sleep.assert_called_once_with(3.0)

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_http_404_includes_sanitized_upstream_response_excerpt_and_does_not_retry(
        self, mock_get, mock_dns
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        not_found = FakeResponse(
            status_code=404,
            headers={"Content-Type": "text/html"},
            chunks=[b"<html><title>Not Found</title><script>secret()</script></html>"],
        )
        mock_get.side_effect = [not_found, not_found]

        results, errors = ct.query_certificates("example.test", max_retries=2, use_fallback=False)

        self.assertEqual(results, [])
        self.assertEqual(mock_get.call_count, 2)
        self.assertTrue(all("HTTP 404" in error for error in errors))
        self.assertTrue(all("Not Found" in error for error in errors))
        self.assertTrue(all("secret()" not in error for error in errors))
        self.assertTrue(all("content-type: text/html" in error for error in errors))

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_exact_and_wildcard_queries_are_passed_as_encoded_parameters(
        self, mock_get, mock_dns
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        mock_get.return_value = FakeResponse(chunks=[b"[]"])

        ct.query_certificates("example.test", max_retries=0, use_fallback=False)

        self.assertEqual(
            [call.kwargs["params"]["q"] for call in mock_get.call_args_list],
            ["example.test", "%.example.test"],
        )
        self.assertTrue(
            all(call.kwargs["params"]["output"] == "json" for call in mock_get.call_args_list)
        )

    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_http_403_is_reported_with_status_and_not_retried(
        self, mock_get, mock_dns
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        denied = FakeResponse(status_code=403)
        successful = FakeResponse(chunks=[b"[]"])
        mock_get.side_effect = [denied, successful]

        results, errors = ct.query_certificates("example.test", max_retries=2, use_fallback=False)

        self.assertEqual(results, [])
        self.assertEqual(mock_get.call_count, 2)
        self.assertTrue(any("HTTP 403" in error for error in errors))
        self.assertTrue(any("after 1 attempt(s)" in error for error in errors))

    @patch("modules.certificate_transparency.time.sleep")
    @patch("modules.certificate_transparency.socket.getaddrinfo")
    @patch("modules.certificate_transparency.requests.get")
    def test_http_503_retries_up_to_three_total_attempts(
        self, mock_get, mock_dns, mock_sleep
    ):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        unavailable = FakeResponse(status_code=503)
        success = FakeResponse(chunks=[b"[]"])
        mock_get.side_effect = [unavailable, unavailable, unavailable, success]

        results, errors = ct.query_certificates("example.test", max_retries=2, use_fallback=False)

        self.assertEqual(results, [])
        self.assertEqual(mock_get.call_count, 4)
        self.assertTrue(any("HTTP 503" in error and "3 attempt(s)" in error for error in errors))
        self.assertEqual(mock_sleep.call_count, 2)
