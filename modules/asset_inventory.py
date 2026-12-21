def build_asset_inventory(
    domain,
    pattern_results=None,
    ct_hostnames=None,
    ct_resolution_results=None,
):
    """
    Merge common-pattern DNS findings with Certificate Transparency
    hostnames and their current DNS-resolution results.
    """
    pattern_results = pattern_results or []
    ct_hostnames = ct_hostnames or []
    ct_resolution_results = ct_resolution_results or []

    assets = {}

    def get_asset(hostname):
        hostname = hostname.strip().lower().rstrip(".")
        if hostname not in assets:
            assets[hostname] = {
                "hostname": hostname,
                "discovery_sources": [],
                "dns_status": "Not checked",
                "dns_records": [],
            }
        return assets[hostname]

    # Add findings from the curated common-hostname inventory.
    for finding in pattern_results:
        status = finding.get("status")
        if status not in ("Found", "Wildcard match"):
            continue

        asset = get_asset(finding.get("hostname", ""))
        if "Common DNS patterns" not in asset["discovery_sources"]:
            asset["discovery_sources"].append("Common DNS patterns")

        records = finding.get("records", [])
        for record in records:
            value = f"{record.get('type', '')}: {record.get('value', '')}"
            if value.strip(": "):
                asset["dns_records"].append(value)

        if records and status == "Found":
            asset["dns_status"] = "Resolves"
        elif status == "Wildcard match" and asset["dns_status"] != "Resolves":
            asset["dns_status"] = "Wildcard-associated"

    # Add every hostname observed in CT, even if it has no DNS response.
    for hostname in ct_hostnames:
        if not hostname or hostname.startswith("*."):
            continue
        asset = get_asset(hostname)
        if "Certificate Transparency" not in asset["discovery_sources"]:
            asset["discovery_sources"].append("Certificate Transparency")

    # Attach current DNS-resolution results for CT discoveries.
    for result in ct_resolution_results:
        hostname = result.get("hostname", "")
        if not hostname:
            continue

        asset = get_asset(hostname)
        status = result.get("status", "DNS error")

        if status == "Resolves":
            asset["dns_status"] = "Resolves"
        elif status == "DNS error":
            if asset["dns_status"] not in ("Resolves", "Wildcard-associated"):
                asset["dns_status"] = "DNS error"
        elif asset["dns_status"] == "Not checked":
            asset["dns_status"] = "No current DNS response"

        for record_type, values in result.get("records", {}).items():
            for value in values:
                formatted = f"{record_type}: {value}"
                if formatted not in asset["dns_records"]:
                    asset["dns_records"].append(formatted)

    # Deduplicate and sort for stable reports.
    inventory = []
    for asset in assets.values():
        asset["discovery_sources"] = sorted(set(asset["discovery_sources"]))
        asset["dns_records"] = sorted(set(asset["dns_records"]))
        inventory.append(asset)

    inventory.sort(key=lambda item: item["hostname"])
    return inventory


def build_assessment_inventory(
    domain,
    dns_report=None,
    txt_report=None,
    email_report=None,
    certificate_report=None,
    pattern_results=None,
    ct_hostnames=None,
    ct_resolution_results=None,
    registration_report=None,
    shodan_report=None,
    module_status_overrides=None,
):
    """Consolidate domain-level findings and discovered hostnames.

    The source reports are retained as-is so the inventory does not discard
    evidence or reinterpret module-specific analysis.
    """
    hostname_inventory = build_asset_inventory(
        domain=domain,
        pattern_results=pattern_results,
        ct_hostnames=ct_hostnames,
        ct_resolution_results=ct_resolution_results,
    )

    reports = {
        "dns_intelligence": dns_report,
        "technology_intelligence": txt_report,
        "email_security": email_report,
    }
    module_status = {
        name: ("Completed" if report is not None else "Not run")
        for name, report in reports.items()
    }
    module_status["certificate_transparency"] = (
        "Completed" if certificate_report is not None else "Not run"
    )
    module_status["subdomain_discovery"] = (
        "Completed" if pattern_results is not None else "Not run"
    )
    module_status["shodan_intelligence"] = (
        "Completed" if shodan_report is not None else "Not run"
    )
    module_status["registration_intelligence"] = (
        "Completed" if registration_report is not None else "Not run"
    )
    if module_status_overrides:
        module_status.update(module_status_overrides)

    return {
        "target": domain,
        "domain_intelligence": {
            "dns_records": dns_report or [],
            "registration": registration_report or {},
        },
        "technology_intelligence": txt_report or {
            "domain": domain, "txt_records": [], "record_count": 0,
            "matched_count": 0,
        },
        "email_security": email_report or {
            "domain": domain,
            "spf": None,
            "dmarc": None,
            "dkim": None,
        },
        "certificate_transparency": certificate_report or {
            "domain": domain,
            "certificate_hostname_records": [],
            "unique_hostname_count": 0,
        },
        "hostname_inventory": hostname_inventory,
        "shodan_intelligence": shodan_report or {
            "provider": "Shodan InternetDB", "status": "Not run",
            "results": [], "errors": [],
        },
        "module_status": module_status,
        # Shodan enrichment is optional and does not make the core assessment
        # incomplete when the user chooses not to run it.
        "scan_completeness": "Complete" if all(
            status == "Completed"
            for name, status in module_status.items()
            if name not in ("shodan_intelligence", "registration_intelligence")
        ) else "Partial",
    }
