"""Passive enrichment using Shodan's public InternetDB summary API.

InternetDB returns previously indexed metadata for public IPv4 addresses. This
module does not connect to discovered services or perform port scanning.
"""
import ipaddress
import json
import socket
from datetime import datetime, timezone

import requests


INTERNETDB_BASE_URL = "https://internetdb.shodan.io"
INTERNETDB_HOST = "internetdb.shodan.io"
REQUEST_TIMEOUT = 10
MAX_RESPONSE_BYTES = 256 * 1024
MAX_IP_LOOKUPS = 25


def _public_ipv4(value):
    """Return a normalized globally routable IPv4 address, otherwise None."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if address.version != 4 or not address.is_global:
        return None
    return str(address)


def _extract_ip_values(value):
    """Extract candidate IP literals from a DNS value without trusting labels."""
    if not isinstance(value, str):
        return []
    candidates = []
    for item in value.replace(",", ";").split(";"):
        candidate = item.strip().split()[0] if item.strip() else ""
        candidate = candidate.strip("()[]")
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 4 and address.is_global:
            candidates.append(str(address))
    return candidates


def collect_public_ipv4s(dns_report=None, hostname_inventory=None):
    """Collect unique public IPv4s from the root DNS report and discovered assets."""
    found = set()

    for record in dns_report or []:
        if record.get("record_type", record.get("type")) != "A":
            continue
        # raw_value avoids UI annotations; value is retained as a fallback.
        raw = record.get("raw_value") or record.get("value") or ""
        found.update(_extract_ip_values(raw))

    for asset in hostname_inventory or []:
        for record in asset.get("dns_records", []) or []:
            if not isinstance(record, str):
                continue
            record_type, separator, value = record.partition(":")
            if separator and record_type.strip().upper() == "A":
                found.update(_extract_ip_values(value))

    return sorted(found)


def _validate_service_endpoint():
    """Fail closed if the fixed InternetDB hostname resolves to a non-public IP."""
    try:
        answers = socket.getaddrinfo(
            INTERNETDB_HOST, 443, type=socket.SOCK_STREAM
        )
    except OSError as error:
        raise ValueError("Unable to resolve the Shodan InternetDB service") from error

    addresses = set()
    for answer in answers:
        try:
            addresses.add(ipaddress.ip_address(answer[4][0].split("%", 1)[0]))
        except ValueError as error:
            raise ValueError("Shodan InternetDB returned an invalid service address") from error

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Shodan InternetDB resolved to a non-public address")


def _lookup_one(ip_address, request_get=None):
    """Fetch and validate one InternetDB record; return a normalized result."""
    ip_address = _public_ipv4(ip_address)
    if not ip_address:
        raise ValueError("Only globally routable IPv4 addresses can be queried")

    _validate_service_endpoint()
    getter = request_get or requests.get
    url = f"{INTERNETDB_BASE_URL}/{ip_address}"

    response = getter(
        url,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
        stream=True,
        headers={
            "User-Agent": "ReconScope/1.0",
            "Accept": "application/json",
        },
    )

    if response.status_code == 404:
        response.close()
        return {
            "ip": ip_address,
            "status": "No indexed data",
            "ports": [],
            "hostnames": [],
            "cpes": [],
            "tags": [],
            "vulns": [],
        }

    if response.status_code in (301, 302, 303, 307, 308):
        response.close()
        raise ValueError("Shodan InternetDB redirect was blocked")

    try:
        response.raise_for_status()
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_RESPONSE_BYTES:
            raise ValueError("Shodan InternetDB response exceeded the size limit")

        body = bytearray()
        for chunk in response.iter_content(chunk_size=8192):
            body.extend(chunk)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError("Shodan InternetDB response exceeded the size limit")

        payload = json.loads(body.decode("utf-8"))
    finally:
        response.close()

    if not isinstance(payload, dict):
        raise ValueError("Shodan InternetDB returned an invalid response")
    if payload.get("ip") != ip_address:
        raise ValueError("Shodan InternetDB response IP did not match the requested IP")

    def string_list(key):
        value = payload.get(key, [])
        if not isinstance(value, list):
            return []
        return [str(item)[:256] for item in value[:200] if isinstance(item, (str, int))]

    ports = payload.get("ports", [])
    if not isinstance(ports, list):
        ports = []
    clean_ports = sorted({
        int(port) for port in ports
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    })

    return {
        "ip": ip_address,
        "status": "Indexed",
        "ports": clean_ports,
        "hostnames": string_list("hostnames"),
        "cpes": string_list("cpes"),
        "tags": string_list("tags"),
        # CVE identifiers are provider-reported indicators, not confirmed findings.
        "vulns": string_list("vulns"),
    }


def analyze_shodan_assets(
    dns_report=None,
    hostname_inventory=None,
    request_get=None,
    max_lookups=MAX_IP_LOOKUPS,
):
    """Enrich up to 25 unique public IPv4s from the authorized assessment data."""
    ips = collect_public_ipv4s(dns_report, hostname_inventory)
    limit = max(1, min(int(max_lookups), MAX_IP_LOOKUPS))
    selected = ips[:limit]
    results = []
    errors = []

    for ip_address in selected:
        try:
            results.append(_lookup_one(ip_address, request_get=request_get))
        except requests.exceptions.Timeout:
            errors.append({"ip": ip_address, "error": "Shodan InternetDB request timed out"})
        except requests.exceptions.RequestException:
            errors.append({"ip": ip_address, "error": "Shodan InternetDB request failed"})
        except (ValueError, json.JSONDecodeError) as error:
            errors.append({"ip": ip_address, "error": str(error)})

    indexed = sum(item["status"] == "Indexed" for item in results)
    return {
        "provider": "Shodan InternetDB",
        "source_url": INTERNETDB_BASE_URL,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": (
            "Retrieved" if selected and not errors
            else "Retrieved with warnings" if results or errors
            else "No eligible public IPv4 addresses"
        ),
        "ips_considered": len(ips),
        "ips_queried": len(selected),
        "ips_not_queried_limit": max(0, len(ips) - len(selected)),
        "indexed_ip_count": indexed,
        "results": results,
        "errors": errors,
        "limitations": [
            "InternetDB data is a third-party index of previously observed services and is not a live scan.",
            "Port, hostname, CPE, tag, and CVE data may be stale or incomplete.",
            "CVE identifiers are provider-reported indicators and do not confirm exploitability.",
            "IP-level results may describe shared hosting, CDN, cloud, or other tenants rather than the target domain.",
            "InternetDB is provided by Shodan for non-commercial use; review Shodan's current terms before any commercial use.",
        ],
    }
