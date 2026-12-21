"""Passive Certificate Transparency metadata lookup via crt.sh."""
import ipaddress
import json
import re
import socket
import time
from urllib.parse import urljoin, urlparse

import requests


CRT_SH_URL = "https://crt.sh/"
CRT_SH_HOST = "crt.sh"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CERTSPOTTER_HOST = "api.certspotter.com"
# crt.sh can be slow under load. Keep connection establishment bounded while
# allowing a longer response-read window for certificate searches.
REQUEST_TIMEOUT = (10, 60)  # (connect timeout, read timeout), seconds
MAX_RETRIES = 2  # three total attempts per individual query
RETRY_DELAY_SECONDS = 2
MAX_RETRY_AFTER_SECONDS = 30
MAX_HTTP_REDIRECTS = 2
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_CERTSPOTTER_PAGES = 5
MAX_CERTSPOTTER_RECORDS = 500


def normalize_hostname(hostname):
    """Normalize a certificate hostname for comparison."""
    if not isinstance(hostname, str):
        return ""
    return hostname.strip().lower().rstrip(".")


def is_in_scope(hostname, domain):
    """Only retain the requested domain and its subdomains."""
    hostname = normalize_hostname(hostname)
    domain = normalize_hostname(domain)
    if not hostname or not domain:
        return False
    if hostname.startswith("*."):
        hostname = hostname[2:]
    return hostname == domain or hostname.endswith("." + domain)


def _validate_ct_url(url, allowed_host=CRT_SH_HOST):
    """Permit an approved CT HTTPS endpoint and globally routable addresses."""
    parsed = urlparse(str(url))
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Certificate lookup permits HTTPS URLs only")
    if parsed.username or parsed.password:
        raise ValueError("Certificate lookup URL contains embedded credentials")
    if parsed.port not in (None, 443):
        raise ValueError("Certificate lookup permits only standard HTTPS port")
    host = parsed.hostname.rstrip(".").lower()
    if host != allowed_host:
        raise ValueError("Certificate lookup request to an unapproved host was blocked")

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as error:
            raise ValueError("Unable to resolve Certificate Transparency service") from error
        addresses = []
        for answer in answers:
            try:
                addresses.append(ipaddress.ip_address(answer[4][0].split("%", 1)[0]))
            except ValueError as error:
                raise ValueError("Certificate service returned an invalid IP address") from error

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Certificate service resolved to a non-public IP address")
    return parsed


def _safe_ct_get(url, *, params=None, timeout=REQUEST_TIMEOUT, headers=None, allowed_host=CRT_SH_HOST):
    """Fetch a CT response with checked redirects and a strict body-size limit."""
    current_url = str(url)
    current_params = params
    request_headers = headers or {"User-Agent": "ReconScope/1.0", "Accept": "application/json"}

    for redirect_count in range(MAX_HTTP_REDIRECTS + 1):
        _validate_ct_url(current_url, allowed_host=allowed_host)
        response = requests.get(
            current_url,
            params=current_params,
            timeout=timeout,
            headers=request_headers,
            allow_redirects=False,
            stream=True,
        )
        current_params = None
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise ValueError("Certificate service redirect omitted its destination")
            if redirect_count >= MAX_HTTP_REDIRECTS:
                raise ValueError("Certificate service redirect limit exceeded")
            current_url = urljoin(current_url, location)
            # Redirects must remain on the same approved provider host.
            _validate_ct_url(current_url, allowed_host=allowed_host)
            continue

        try:
            response.raise_for_status()
        except requests.exceptions.RequestException:
            # Preserve a short, sanitized upstream diagnostic before closing the
            # streamed response. This helps distinguish an endpoint 404 page
            # from an upstream proxy or service-generated error.
            response._reconscope_error_excerpt = _read_http_error_excerpt(response)
            response.close()
            raise
        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_BYTES:
                    response.close()
                    raise ValueError("Certificate service response exceeded size limit")
            except ValueError as error:
                response.close()
                if str(error) == "Certificate service response exceeded size limit":
                    raise
                # Invalid Content-Length is ignored; streamed size remains enforced.

        chunks = []
        total = 0
        try:
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    raise ValueError("Certificate service response exceeded size limit")
                chunks.append(chunk)
        finally:
            response.close()
        response._reconscope_content = b"".join(chunks)
        return response

    raise ValueError("Certificate service redirect limit exceeded")


def _request_is_retryable(error):
    """Retry temporary HTTP responses and network failures only."""
    response = getattr(error, "response", None)
    if response is not None:
        return response.status_code == 429 or response.status_code >= 500
    return isinstance(error, (requests.exceptions.Timeout, requests.exceptions.ConnectionError))


def _retry_delay(error, attempt):
    """Return a bounded delay, respecting a numeric Retry-After when supplied."""
    response = getattr(error, "response", None)
    retry_after = response.headers.get("Retry-After") if response is not None else None
    if retry_after:
        try:
            return min(MAX_RETRY_AFTER_SECONDS, max(0.0, float(retry_after)))
        except (TypeError, ValueError):
            pass
    return min(MAX_RETRY_AFTER_SECONDS, RETRY_DELAY_SECONDS * (2 ** attempt))


def _read_http_error_excerpt(response, max_bytes=2048, max_chars=240):
    """Read a tiny, sanitized text excerpt from an HTTP error response."""
    chunks = []
    remaining = max_bytes
    try:
        for chunk in response.iter_content(chunk_size=512):
            if not chunk:
                continue
            piece = chunk[:remaining]
            chunks.append(piece)
            remaining -= len(piece)
            if remaining <= 0 or len(piece) < len(chunk):
                break
    except Exception:
        return ""

    text = b"".join(chunks).decode("utf-8", errors="replace")
    # Strip markup and active content; only retain a short text diagnostic.
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]*>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_chars]


def _request_error_detail(error):
    """Return useful, bounded HTTP diagnostics without dumping raw responses."""
    response = getattr(error, "response", None)
    if response is not None:
        status = getattr(response, "status_code", None)
        reason = getattr(response, "reason", None)
        detail = f"HTTP {status}" if status is not None else "HTTP error"
        if reason:
            detail += f" ({str(reason)[:100]})"
        headers = getattr(response, "headers", {}) or {}
        content_type = headers.get("Content-Type") or headers.get("content-type")
        if content_type:
            detail += f"; content-type: {str(content_type)[:80]}"
        excerpt = getattr(response, "_reconscope_error_excerpt", "")
        if excerpt:
            detail += f"; response: {excerpt}"
        return detail
    return type(error).__name__


def _request_json(url, params, *, allowed_host, max_retries=2):
    """Fetch one provider JSON page with bounded transient-error retries."""
    for attempt in range(max_retries + 1):
        try:
            response = _safe_ct_get(
                url,
                params=params,
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": "ReconScope/1.0", "Accept": "application/json"},
                allowed_host=allowed_host,
            )
            payload = json.loads(response._reconscope_content.decode("utf-8"))
            if not isinstance(payload, list):
                raise ValueError("Unexpected certificate provider response format")
            return payload
        except requests.exceptions.RequestException as error:
            if attempt < max_retries and _request_is_retryable(error):
                time.sleep(_retry_delay(error, attempt))
                continue
            raise RuntimeError(
                f"{_request_error_detail(error)} after {attempt + 1} attempt(s)"
            ) from error
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError(f"Invalid JSON response ({type(error).__name__})") from error
    return []


def _query_certspotter(domain, max_retries=2):
    """Query SSLMate Cert Spotter as a bounded fallback CT index.

    The unauthenticated API has limited evaluation usage. We deliberately cap
    pagination and record count so a single assessment cannot crawl an
    unbounded issuance history. Cert Spotter returns unexpired issuances.
    """
    certificates = []
    errors = []
    after = None
    for page_number in range(1, MAX_CERTSPOTTER_PAGES + 1):
        params = {
            "domain": domain,
            "include_subdomains": "true",
            "match_wildcards": "true",
            "expand": ["dns_names", "issuer", "discovered_at"],
        }
        if after:
            params["after"] = after
        try:
            page = _request_json(
                CERTSPOTTER_URL,
                params,
                allowed_host=CERTSPOTTER_HOST,
                max_retries=max_retries,
            )
        except Exception as error:
            errors.append(f"Cert Spotter page {page_number}: {str(error)[:240]}")
            break

        if not page:
            break
        for item in page:
            if not isinstance(item, dict):
                continue
            dns_names = item.get("dns_names") or []
            if not isinstance(dns_names, list):
                dns_names = []
            issuer = item.get("issuer") or {}
            if isinstance(issuer, dict):
                issuer_name = issuer.get("friendly_name") or issuer.get("name") or ""
            else:
                issuer_name = str(issuer)
            certificates.append({
                "id": item.get("id") or item.get("cert_sha256"),
                "common_name": "",
                "name_value": "\n".join(
                    str(name) for name in dns_names if isinstance(name, str)
                ),
                "issuer_name": issuer_name,
                "not_before": item.get("not_before") or "",
                "not_after": item.get("not_after") or "",
                "entry_timestamp": item.get("discovered_at") or "",
                "source": "Cert Spotter",
                "cert_sha256": item.get("cert_sha256"),
            })
            if len(certificates) >= MAX_CERTSPOTTER_RECORDS:
                errors.append(
                    f"Cert Spotter result limit reached ({MAX_CERTSPOTTER_RECORDS} records); additional pages were not requested"
                )
                return certificates, errors

        next_after = page[-1].get("id") if isinstance(page[-1], dict) else None
        if not next_after or next_after == after:
            break
        after = str(next_after)
    else:
        if certificates:
            errors.append(
                f"Cert Spotter pagination capped at {MAX_CERTSPOTTER_PAGES} pages"
            )
    return certificates, errors


def query_certificates(domain, max_retries=None, use_fallback=True):
    """Query crt.sh, then fall back to Cert Spotter when primary lookup fails.

    crt.sh exact and wildcard queries are independent. Successful primary
    results are retained. If either primary query fails, or both return no
    records, Cert Spotter is queried for the domain and all subdomains. The
    fallback is bounded, source-labelled, and deduplicated downstream.
    """
    results = []
    errors = []
    domain = normalize_hostname(domain)
    if not domain:
        return results, ["A valid domain is required for certificate lookup."]

    retry_limit = MAX_RETRIES if max_retries is None else max(0, int(max_retries))
    for query in (domain, f"%.{domain}"):
        try:
            data = _request_json(
                CRT_SH_URL,
                {"q": query, "output": "json"},
                allowed_host=CRT_SH_HOST,
                max_retries=retry_limit,
            )
            valid_rows = [row for row in data if isinstance(row, dict)]
            if len(valid_rows) != len(data):
                errors.append(
                    f"crt.sh skipped {len(data) - len(valid_rows)} malformed certificate record(s) for query: {query}"
                )
            for row in valid_rows:
                row.setdefault("source", "crt.sh")
            results.extend(valid_rows)
        except Exception as error:
            errors.append(
                f"crt.sh certificate search failed for query {query}: {str(error)[:300]}"
            )

    # Use the independent index if crt.sh is unavailable or returned no data.
    if use_fallback and (errors or not results):
        fallback_results, fallback_errors = _query_certspotter(
            domain, max_retries=retry_limit
        )
        results.extend(fallback_results)
        errors.extend(fallback_errors)
        if not fallback_results and not fallback_errors:
            errors.append("Cert Spotter returned no unexpired certificate issuances")

    # Deduplicate equivalent records across providers while retaining the
    # provider label on each surviving record.
    deduplicated = {}
    for item in results:
        names = item.get("name_value") or ""
        normalized_names = tuple(sorted({
            normalize_hostname(name)
            for name in str(names).splitlines()
            if normalize_hostname(name)
        }))
        fingerprint = item.get("cert_sha256")
        key = (
            str(fingerprint or ""),
            normalized_names,
            str(item.get("not_before") or ""),
            str(item.get("not_after") or ""),
        )
        if key not in deduplicated:
            deduplicated[key] = item
    return list(deduplicated.values()), errors


def extract_certificate_hostnames(certificates, domain):
    """Extract unique in-scope hostnames from certificate records."""
    discovered = {}
    for certificate in certificates:
        if not isinstance(certificate, dict):
            continue
        certificate_id = certificate.get("id")
        issuer = certificate.get("issuer_name") or ""
        common_name = certificate.get("common_name") or ""
        not_before = certificate.get("not_before") or ""
        not_after = certificate.get("not_after") or ""
        logged_at = certificate.get("entry_timestamp") or ""
        raw_names = certificate.get("name_value") or ""
        if not isinstance(raw_names, str):
            raw_names = str(raw_names)
        names = set()
        if isinstance(common_name, str) and common_name.strip():
            names.add(common_name.strip())
        for name in raw_names.splitlines():
            if name.strip():
                names.add(name.strip())
        for raw_name in names:
            hostname = normalize_hostname(raw_name)
            if not is_in_scope(hostname, domain):
                continue
            is_wildcard = hostname.startswith("*.")
            if is_wildcard:
                hostname = hostname[2:]
            key = (hostname, certificate_id)
            discovered[key] = {
                "hostname": hostname,
                "wildcard_certificate": is_wildcard,
                "certificate_id": certificate_id,
                "common_name": common_name,
                "issuer": issuer,
                "not_before": not_before,
                "not_after": not_after,
                "logged_at": logged_at,
                "source": certificate.get("source", "crt.sh"),
            }
    results = list(discovered.values())
    results.sort(key=lambda item: (item["hostname"], item["not_before"]))
    return results


def analyze_certificates(domain, max_retries=None):
    """Run Certificate Transparency intelligence.

    ``max_retries`` is forwarded to the query layer; callers coordinating a
    whole-assessment retry budget can set it to zero.
    """
    certificates, errors = query_certificates(domain, max_retries=max_retries)
    hostnames = extract_certificate_hostnames(certificates, domain)
    unique_hostnames = sorted({item["hostname"] for item in hostnames})
    wildcard_count = sum(1 for item in hostnames if item["wildcard_certificate"])
    return {
        "domain": domain,
        "certificate_records_retrieved": len(certificates),
        "unique_hostnames": unique_hostnames,
        "unique_hostname_count": len(unique_hostnames),
        "certificate_hostname_records": hostnames,
        "wildcard_certificate_records": wildcard_count,
        "errors": errors,
        "source": " + ".join(sorted({item.get("source", "crt.sh") for item in certificates})) if certificates else "No CT provider returned records",
        "sources_used": sorted({item.get("source", "crt.sh") for item in certificates}),
        "provider_status": {
            "crt.sh": (
                "Success" if any(item.get("source") == "crt.sh" for item in certificates)
                else "Error" if any(str(error).startswith("crt.sh") for error in errors)
                else "No records"
            ),
            "Cert Spotter": (
                "Success" if any(item.get("source") == "Cert Spotter" for item in certificates)
                else "Error" if any(str(error).startswith("Cert Spotter") for error in errors)
                else "No records" if any("Cert Spotter returned no" in str(error) for error in errors)
                else "Not needed"
            ),
        },
    }
