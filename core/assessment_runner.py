"""Coordinate ReconScope's passive domain assessment modules."""

from datetime import datetime, timezone

from modules.dns_analysis import analyze_dns
from modules.txt_intelligence import analyze_txt
from modules.email_security import analyze_email_security
from modules.certificate_transparency import analyze_certificates
from modules.subdomain_discovery import discover_subdomains, resolve_certificate_hostnames
from modules.rdap_intelligence import analyze_domain_registration
from modules.shodan_intelligence import analyze_shodan_assets
from modules.asset_inventory import build_assessment_inventory
from modules.reporting import build_report_data


CT_TOTAL_ATTEMPTS = 3


def _notify(progress_callback, step, status, index, total, detail=""):
    if progress_callback:
        progress_callback({
            "step": step,
            "status": status,
            "index": index,
            "total": total,
            "detail": detail,
        })


def run_full_assessment(domain, progress_callback=None):
    """Run all passive modules and build report data, preserving partial results.

    Certificate Transparency is attempted at most three times total. Each CT
    attempt disables its own inner retry loop so retries cannot multiply.
    Individual module exceptions are recorded and do not abort later steps.
    """
    total = 8
    statuses = {}
    errors = []
    data = {
        "dns_report": None,
        "txt_report": None,
        "email_report": None,
        "certificate_report": None,
        "pattern_results": None,
        "ct_hostnames": [],
        "ct_resolution_results": [],
        "registration_report": None,
        "shodan_report": None,
    }

    def run_step(key, label, index, function):
        _notify(progress_callback, label, "running", index, total)
        try:
            value = function()
            data[key] = value
            statuses[key] = "Completed"
            _notify(progress_callback, label, "completed", index, total)
            return value
        except Exception as error:  # A failed module must not abort the assessment.
            statuses[key] = "Failed"
            errors.append({"module": key, "error": type(error).__name__})
            _notify(progress_callback, label, "failed", index, total, type(error).__name__)
            return None

    dns_report = run_step(
        "dns_report", "DNS intelligence", 1, lambda: analyze_dns(domain)
    )
    txt_report = run_step(
        "txt_report", "Technology / TXT intelligence", 2, lambda: analyze_txt(domain)
    )
    email_report = run_step(
        "email_report", "Email security", 3, lambda: analyze_email_security(domain)
    )

    # The CT module retries exact-domain and wildcard queries independently.
    # This prevents a successful query from being repeated when its sibling fails.
    _notify(progress_callback, "Certificate Transparency", "running", 4, total)
    try:
        ct_report = analyze_certificates(domain, max_retries=2)
        if not isinstance(ct_report, dict):
            raise ValueError("Certificate Transparency returned an invalid report")
        data["certificate_report"] = ct_report
        data["ct_hostnames"] = ct_report.get("unique_hostnames") or []
        ct_errors = ct_report.get("errors") or []
        certificate_count = ct_report.get("certificate_records_retrieved", 0) or 0
        if ct_errors and certificate_count:
            statuses["certificate_report"] = "Completed with warnings"
            _notify(
                progress_callback, "Certificate Transparency",
                "completed_with_warnings", 4, total,
                f"{certificate_count} certificate record(s) retained; some queries failed",
            )
        elif ct_errors:
            statuses["certificate_report"] = "Failed"
            _notify(
                progress_callback, "Certificate Transparency",
                "failed", 4, total, "; ".join(str(item) for item in ct_errors)[:300],
            )
        else:
            statuses["certificate_report"] = "Completed"
            _notify(progress_callback, "Certificate Transparency", "completed", 4, total)
    except Exception as error:
        statuses["certificate_report"] = "Failed"
        errors.append({"module": "certificate_transparency", "error": type(error).__name__})
        _notify(
            progress_callback, "Certificate Transparency", "failed", 4, total,
            type(error).__name__,
        )

    def discover():
        return discover_subdomains(domain)

    pattern_results = run_step(
        "pattern_results", "Subdomain discovery", 5, discover
    )

    def resolve_ct():
        return resolve_certificate_hostnames(data.get("ct_hostnames") or [])

    # Resolution is part of subdomain discovery; retain empty results if CT failed.
    try:
        data["ct_resolution_results"] = resolve_ct()
    except Exception as error:
        errors.append({"module": "certificate_hostname_resolution", "error": type(error).__name__})
        statuses["pattern_results"] = "Completed with warnings" if pattern_results is not None else statuses.get("pattern_results", "Failed")

    registration = run_step(
        "registration_report", "DNS registrar / RDAP intelligence", 6,
        lambda: analyze_domain_registration(domain),
    )

    # Build inventory once, then enrich only public IPs discovered in that data.
    inventory = build_assessment_inventory(
        domain=domain,
        dns_report=dns_report,
        registration_report=registration,
        txt_report=txt_report,
        email_report=email_report,
        certificate_report=data.get("certificate_report"),
        pattern_results=pattern_results,
        ct_hostnames=data.get("ct_hostnames"),
        ct_resolution_results=data.get("ct_resolution_results"),
        module_status_overrides={
            "dns_intelligence": statuses.get("dns_report", "Failed"),
            "technology_intelligence": statuses.get("txt_report", "Failed"),
            "email_security": statuses.get("email_report", "Failed"),
            "certificate_transparency": statuses.get("certificate_report", "Failed"),
            "subdomain_discovery": statuses.get("pattern_results", "Failed"),
            "registration_intelligence": statuses.get("registration_report", "Failed"),
        },
    )
    hostname_inventory = inventory.get("hostname_inventory") or []
    shodan = run_step(
        "shodan_report", "Shodan InternetDB enrichment", 7,
        lambda: analyze_shodan_assets(dns_report=dns_report, hostname_inventory=hostname_inventory),
    )

    # Rebuild with Shodan results and final per-module statuses.
    inventory = build_assessment_inventory(
        domain=domain,
        dns_report=dns_report,
        registration_report=registration,
        shodan_report=shodan,
        txt_report=txt_report,
        email_report=email_report,
        certificate_report=data.get("certificate_report"),
        pattern_results=pattern_results,
        ct_hostnames=data.get("ct_hostnames"),
        ct_resolution_results=data.get("ct_resolution_results"),
        module_status_overrides={
            "dns_intelligence": statuses.get("dns_report", "Failed"),
            "technology_intelligence": statuses.get("txt_report", "Failed"),
            "email_security": statuses.get("email_report", "Failed"),
            "certificate_transparency": statuses.get("certificate_report", "Failed"),
            "subdomain_discovery": statuses.get("pattern_results", "Failed"),
            "registration_intelligence": statuses.get("registration_report", "Failed"),
            "shodan_intelligence": statuses.get("shodan_report", "Failed"),
        },
    )
    final_statuses = inventory.get("module_status") or {}
    all_success = all(value == "Completed" for value in final_statuses.values())
    inventory["scan_completeness"] = "Complete" if all_success else "Partial"
    inventory["operational_errors"] = errors

    _notify(progress_callback, "Report generation", "running", 8, total)
    report_data = build_report_data(inventory)
    report_data["operational_errors"] = errors
    _notify(progress_callback, "Report generation", "completed", 8, total)

    return {
        "target": domain,
        "assessment": inventory,
        "report_data": report_data,
        "module_status": final_statuses,
        "operational_errors": errors,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
