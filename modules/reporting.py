"""Build portable ReconScope assessment reports from collected module results."""

from datetime import datetime, timezone
from copy import deepcopy
from html import escape
import json


REPORT_LIMITATIONS = [
    "This report summarizes passive public DNS and Certificate Transparency information collected by ReconScope.",
    "Public DNS and certificate records do not prove that a hostname currently serves an application or that a service is secure.",
    "Technology matches are heuristic indicators based on published TXT values; they do not confirm active product use.",
    "DKIM discovery checks a configured list of common selectors. Custom selectors may not be discovered.",
    "Subdomain discovery checks a curated hostname list. Wildcard detection is heuristic and may produce false positives or negatives.",
    "ReconScope does not perform exploitation, authentication attempts, or intrusive vulnerability testing.",
    "Shodan InternetDB results are third-party historical observations; shared IP infrastructure may include unrelated tenants, and CVE identifiers are not confirmation of exploitability.",
    "Shodan InternetDB is offered for non-commercial use; review the provider's current terms before commercial use.",
]


def build_report_data(assessment, generated_at=None):
    """Wrap the consolidated assessment with report metadata and honest limitations."""
    generated_at = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    assessment = deepcopy(assessment or {})
    # Preserve the complete registration result in both report formats. The
    # registration module already normalizes RDAP/WHOIS fields and attributes
    # supplementary contact records to their sources; report generation must
    # not silently discard populated registrar fields.
    domain_intelligence = assessment.get("domain_intelligence") or {}
    registration = domain_intelligence.get("registration") or {}
    if registration:
        domain_intelligence["registration"] = registration
        assessment["domain_intelligence"] = domain_intelligence
    # Wildcard-associated pattern matches are not reliable individual assets.
    # Keep them out of both HTML and JSON reports, without mutating the live
    # assessment held by the Streamlit application.
    original_inventory = assessment.get("hostname_inventory", []) or []
    assessment["hostname_inventory"] = [
        item for item in original_inventory
        if str(item.get("dns_status", "")).strip().lower() != "wildcard-associated"
    ]
    target = assessment.get("target", "Unknown target")
    module_status = assessment.get("module_status", {})
    hostname_inventory = assessment.get("hostname_inventory", [])
    dns_records = (assessment.get("domain_intelligence") or {}).get("dns_records", [])
    registration = (assessment.get("domain_intelligence") or {}).get("registration") or {}
    technology = assessment.get("technology_intelligence") or {}
    email = assessment.get("email_security") or {}
    ct = assessment.get("certificate_transparency") or {}
    shodan = assessment.get("shodan_intelligence") or {}

    operational_notes = []
    certificate_errors = ct.get("errors", []) or []
    for error in certificate_errors:
        operational_notes.append(f"Certificate Transparency lookup: {error}")

    registration = (assessment.get("domain_intelligence") or {}).get("registration") or {}
    for error in registration.get("errors", []) or []:
        operational_notes.append(f"Domain registration lookup: {error}")
    for error in shodan.get("errors", []) or []:
        ip_label = error.get("ip", "unknown IP")
        message = error.get("error", "lookup error")
        operational_notes.append(f"Shodan InternetDB lookup for {ip_label}: {message}")

    for record in dns_records:
        if record.get("status") in ("Timeout", "Lookup error", "DNS server unavailable"):
            operational_notes.append(
                f"DNS {record.get('record_type', record.get('type', 'record'))}: "
                f"{record.get('status')} - {record.get('value', '')}"
            )

    report_completeness = assessment.get("scan_completeness", "Partial")
    if operational_notes:
        report_completeness = "Partial"

    findings = []
    for section_name, section in (
        ("SPF", email.get("spf") or {}),
        ("DMARC", email.get("dmarc") or {}),
        ("DKIM", email.get("dkim") or {}),
    ):
        for item in section.get("findings", []) or []:
            findings.append({
                "area": section_name,
                "severity": item.get("severity", "Info"),
                "title": item.get("title", "Untitled finding"),
                "description": item.get("description", ""),
            })

    return {
        "report_title": "ReconScope Security Assessment",
        "report_version": 1,
        "target": target,
        "generated_at_utc": generated_at,
        "scan_completeness": report_completeness,
        "module_status": module_status,
        "operational_notes": operational_notes,
        "executive_summary": {
            "modules_completed": sum(1 for value in module_status.values() if value == "Completed"),
            "modules_total": len(module_status),
            "dns_records_reported": len(dns_records),
            "registration_information_available": bool(registration and registration.get("status") in ("Retrieved", "Retrieved with warnings")),
            "txt_records_reported": technology.get("record_count", len(technology.get("txt_records", []))),
            "technology_indicator_matches": technology.get("matched_count", 0),
            "certificate_hostnames": ct.get("unique_hostname_count", len(ct.get("unique_hostnames", []))),
            "discovered_hostnames": len(hostname_inventory),
            "email_security_findings": len(findings),
            "shodan_ips_queried": shodan.get("ips_queried", 0),
            "shodan_ips_with_data": shodan.get("indexed_ip_count", 0),
        },
        "findings": findings,
        "assessment": assessment,
        "limitations": REPORT_LIMITATIONS,
    }


def render_json_report(report_data):
    """Serialize a complete report without dropping module evidence."""
    return json.dumps(report_data, indent=2, ensure_ascii=False)


def _e(value):
    return escape(str(value if value is not None else ""), quote=True)


def _registration_rows(registration):
    """Flatten every populated RDAP/WHOIS field into readable report rows.

    Scalar values nested in contact objects, DNSSEC data, source-status
    records, unmatched vCards, and supplementary WHOIS fields are all shown.
    Empty values are omitted; lists of structured records retain item labels
    so repeated contacts or source records remain distinguishable.
    """
    rows = []

    def humanize(part):
        text = str(part).replace("_", " ").replace("-", " ").strip()
        return text.title()

    def add_row(path, value):
        label = " ".join(part for part in path if part)
        if label and value is not None:
            rows.append((label, str(value)))

    def visit(value, path):
        if value is None or value == "":
            return
        if isinstance(value, dict):
            for key, child in value.items():
                visit(child, path + [humanize(key)])
        elif isinstance(value, (list, tuple, set)):
            items = list(value)
            if not items:
                return
            # Lists of simple values are best displayed together in one row.
            if all(not isinstance(item, (dict, list, tuple, set)) for item in items):
                rendered = [str(item) for item in items if item is not None and item != ""]
                if rendered:
                    add_row(path, "; ".join(rendered))
                return
            # Structured list entries need separate paths to avoid losing
            # values or making repeated contacts indistinguishable.
            for index, item in enumerate(items, start=1):
                if isinstance(item, (dict, list, tuple, set)):
                    visit(item, path + [f"Item {index}"])
                elif item is not None and item != "":
                    add_row(path + [f"Item {index}"], item)
        else:
            add_row(path, value)

    if isinstance(registration, dict):
        for key, value in registration.items():
            visit(value, [humanize(key)])
    return rows


def _table(headers, rows, table_id="report-table"):
    if not rows:
        return '<p class="muted">No data reported for this section.</p>'
    head = "".join(f"<th>{_e(item)}</th>" for item in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_e(value)}</td>" for value in row) + "</tr>"
        for row in rows
    )
    return f'<div class="table-wrap"><table id="{_e(table_id)}" data-resizable-table="true"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>' 


def render_html_report(report_data):
    """Render a self-contained, printable HTML assessment report."""
    assessment = report_data.get("assessment") or {}
    summary = report_data.get("executive_summary") or {}
    status = report_data.get("module_status") or {}
    dns_records = (assessment.get("domain_intelligence") or {}).get("dns_records", [])
    registration = (assessment.get("domain_intelligence") or {}).get("registration") or {}
    technology = assessment.get("technology_intelligence") or {}
    email = assessment.get("email_security") or {}
    ct = assessment.get("certificate_transparency") or {}
    shodan = assessment.get("shodan_intelligence") or {}
    assets = assessment.get("hostname_inventory") or []

    status_rows = [(name.replace("_", " ").title(), value) for name, value in status.items()]
    registration_rows = _registration_rows(registration)
    if not registration_rows:
        registration_rows = [("Registration information", "Not publicly available")]
    dns_rows = [
        (item.get("record_type", item.get("type", "")), item.get("status", ""), item.get("value", ""))
        for item in dns_records
    ]
    txt_rows = [
        (item.get("record_name") or item.get("name") or report_data.get("target", ""),
         item.get("record", ""),
         ", ".join(match.get("name", "") for match in item.get("indicators", [])))
        for item in technology.get("txt_records", [])
    ]
    email_rows = []
    for label, key in (("SPF", "spf"), ("DMARC", "dmarc"), ("DKIM", "dkim")):
        item = email.get(key) or {}
        details = item.get("record") or "; ".join(item.get("records", [])) or (
            f"{len(item.get('discovered', []))} selector(s) discovered"
            if item.get("discovered") else "No details reported"
        )
        email_rows.append((label, item.get("status", "Not run"), details))
    cert_rows = [
        (item.get("hostname", ""), item.get("issuer", ""), item.get("not_before", ""), item.get("not_after", ""), item.get("source", "Unknown"))
        for item in ct.get("certificate_hostname_records", [])
    ]
    ct_provider_status = ct.get("provider_status") or {}
    ct_provider_note = (
        "Provider status: " + "; ".join(
            f"{_e(provider)}: {_e(provider_state)}"
            for provider, provider_state in ct_provider_status.items()
        )
    ) if ct_provider_status else "Provider status was not reported."
    asset_rows = [
        (item.get("hostname", ""), ", ".join(item.get("discovery_sources", [])),
         item.get("dns_status", ""), "; ".join(item.get("dns_records", [])))
        for item in assets
    ]
    shodan_rows = [
        (
            item.get("ip", ""),
            ", ".join(map(str, item.get("ports", []))),
            ", ".join(item.get("hostnames", [])),
            ", ".join(item.get("cpes", [])),
            ", ".join(item.get("tags", [])),
            ", ".join(item.get("vulns", [])),
            item.get("status", ""),
        )
        for item in shodan.get("results", [])
    ]
    finding_rows = [
        (item.get("area", ""), item.get("severity", ""), item.get("title", ""), item.get("description", ""))
        for item in report_data.get("findings", [])
    ]

    cards = [
        ("Modules completed", f"{summary.get('modules_completed', 0)}/{summary.get('modules_total', 0)}"),
        ("DNS records", summary.get("dns_records_reported", 0)),
        ("TXT indicator matches", summary.get("technology_indicator_matches", 0)),
        ("Discovered hostnames", summary.get("discovered_hostnames", 0)),
        ("Shodan IPs with data", summary.get("shodan_ips_with_data", 0)),
    ]
    card_html = "".join(
        f'<div class="metric"><div class="metric-value">{_e(value)}</div><div class="metric-label">{_e(label)}</div></div>'
        for label, value in cards
    )
    limitations_html = "".join(f"<li>{_e(item)}</li>" for item in report_data.get("limitations", []))
    findings_html = _table(["Area", "Severity", "Finding", "Description"], finding_rows, "findings-table")
    if not finding_rows:
        findings_html = '<p class="muted">No email-security findings were included in the collected results.</p>'

    operational_notes = report_data.get("operational_notes", [])
    operational_html = (
        "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in operational_notes) + "</ul>"
        if operational_notes else '<p class="muted">No module-level lookup errors were reported.</p>'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconScope Assessment - {_e(report_data.get('target'))}</title>
<style>
:root {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #f3f5f8; color: #17202b; font: 14px/1.55 Arial, sans-serif; }}
main {{ max-width: 1120px; margin: 32px auto; padding: 0 20px 40px; }}
header {{ background: #17202b; color: #fff; padding: 30px; border-radius: 14px; }}
header h1 {{ margin: 0 0 8px; font-size: 28px; }}
header p {{ margin: 4px 0; color: #d9e1eb; }}
section {{ background: #fff; margin-top: 18px; padding: 22px; border: 1px solid #e0e5ec; border-radius: 12px; }}
h2 {{ margin: 0 0 14px; font-size: 19px; }}
h3 {{ margin: 18px 0 8px; font-size: 15px; }}
.metrics {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap: 12px; margin-top: 18px; }}
.metric {{ background: #fff; border: 1px solid #e0e5ec; border-radius: 10px; padding: 16px; }}
.metric-value {{ font-size: 24px; font-weight: 700; }}
.metric-label,.muted {{ color: #637083; }}
.table-wrap {{ overflow-x: auto; max-width: 100%; overscroll-behavior-x: contain; }}
table {{ width: 100%; border-collapse: collapse; min-width: 560px; table-layout: fixed; }}
th {{ position: relative; }}
th .column-resizer {{ position: absolute; top: 0; right: -3px; width: 7px; height: 100%; cursor: col-resize; user-select: none; touch-action: none; z-index: 2; }}
th .column-resizer:hover, th .column-resizer.is-dragging {{ background: #6b9bd2; opacity: .65; }}
body.is-resizing-columns {{ cursor: col-resize; user-select: none; }}
th,td {{ text-align: left; vertical-align: top; padding: 9px 10px; border-bottom: 1px solid #e7ebf0; overflow-wrap: anywhere; }}
th {{ background: #f6f8fa; }}
ul {{ padding-left: 22px; }}
footer {{ color: #637083; text-align: center; margin: 20px; font-size: 12px; }}
@media print {{ body {{ background: #fff; }} main {{ margin: 0 auto; max-width: none; }} section,header {{ break-inside: avoid; }} }}
</style>
</head>
<body><main>
<header>
<h1>ReconScope Security Assessment</h1>
<p><strong>Target:</strong> {_e(report_data.get('target'))}</p>
<p><strong>Generated (UTC):</strong> {_e(report_data.get('generated_at_utc'))}</p>
<p><strong>Assessment status:</strong> {_e(report_data.get('scan_completeness', 'Partial'))}</p>
</header>
<div class="metrics">{card_html}</div>
<section><h2>1. Executive Summary</h2>
<p>This report consolidates the ReconScope module results available for <strong>{_e(report_data.get('target'))}</strong> at the time of report generation. It is a technical summary of collected evidence, not a certification or guarantee of security.</p>
{_table(["Module", "Status"], status_rows, "module-status-table")}
</section>
<section><h2>2. Domain &amp; DNS Intelligence</h2>{_table(["Record type", "Status", "Value"], dns_rows, "dns-records-table")}
<h3>Domain Registration Intelligence</h3>
<p class="muted">Registration details are sourced from public RDAP data. Contact fields may be redacted or unavailable.</p>
{_table(["Field", "Value"], registration_rows, "registration-table")}</section>
<section><h2>3. Technology Intelligence</h2>
<p>Technology indicators are heuristic matches in published TXT record values.</p>
{_table(["Record name", "TXT value", "Matched indicators"], txt_rows, "txt-intelligence-table")}</section>
<section><h2>4. Email Security</h2>
{_table(["Area", "Status", "Evidence / details"], email_rows, "email-security-table")}
<h3>Reported findings</h3>{findings_html}</section>
<section><h2>5. Certificate Transparency Evidence</h2>
<p>Certificate Transparency records represent publicly logged certificate metadata. Results may come from more than one independent index.</p>
<p class="muted">{ct_provider_note}</p>
{_table(["Hostname", "Issuer", "Valid from", "Valid until", "Source"], cert_rows, "certificate-table")}</section>
<section><h2>6. Discovered Hostname Inventory</h2>
{_table(["Hostname", "Discovery sources", "DNS status", "DNS records"], asset_rows, "asset-inventory-table")}</section>
<section><h2>7. Shodan InternetDB Intelligence</h2>
<p>These are third-party, previously indexed observations, not live scans. Shared IP infrastructure may include unrelated tenants. CVE identifiers are provider-reported indicators, not confirmation of exploitability.</p>
{_table(["IP address", "Observed ports", "Hostnames", "CPE indicators", "Tags", "CVE identifiers", "Status"], shodan_rows, "shodan-table")}
<p class="muted">Provider: {_e(shodan.get("provider", "Not run"))} · Checked (UTC): {_e(shodan.get("checked_at_utc", "Not run"))}</p>
</section>
<section><h2>8. Operational Notes</h2>{operational_html}</section>
<section><h2>9. Scope, Methodology &amp; Limitations</h2>
<p>ReconScope's included checks use publicly available DNS and Certificate Transparency data. The report contains only results from modules that were run for this target.</p>
<ul>{limitations_html}</ul></section>
<footer>Generated by ReconScope · Open-source OSINT &amp; Security Reconnaissance</footer>
</main>
<script>
(() => {{
  "use strict";
  const MIN_COLUMN_WIDTH = 72;
  const STORAGE_PREFIX = "reconscope-report-column-widths-v1:";
  const tables = document.querySelectorAll("table[data-resizable-table]");
  tables.forEach((table) => {{
    const headers = Array.from(table.querySelectorAll("thead th"));
    if (!headers.length) return;
    const tableKey = STORAGE_PREFIX + table.id + ":" +
      headers.map((cell) => cell.textContent.trim()).join("|");
    let saved = {{}};
    try {{ saved = JSON.parse(localStorage.getItem(tableKey) || "{{}}"); }}
    catch (_) {{ saved = {{}}; }}

    const applyWidth = (index, width) => {{
      const safeWidth = Math.max(MIN_COLUMN_WIDTH, Math.round(width));
      headers[index].style.width = safeWidth + "px";
      table.querySelectorAll("tbody tr").forEach((row) => {{
        if (row.cells[index]) row.cells[index].style.width = safeWidth + "px";
      }});
      return safeWidth;
    }};

    headers.forEach((header, index) => {{
      const initial = Number(saved[index]);
      if (Number.isFinite(initial) && initial >= MIN_COLUMN_WIDTH) {{
        applyWidth(index, initial);
      }}
      const grip = document.createElement("span");
      grip.className = "column-resizer";
      grip.setAttribute("role", "separator");
      grip.setAttribute("aria-orientation", "vertical");
      grip.setAttribute("aria-label", "Resize " + header.textContent.trim() + " column");
      grip.tabIndex = 0;
      header.appendChild(grip);

      grip.addEventListener("pointerdown", (event) => {{
        event.preventDefault();
        const startX = event.clientX;
        const startWidth = header.getBoundingClientRect().width;
        grip.classList.add("is-dragging");
        document.body.classList.add("is-resizing-columns");
        try {{ grip.setPointerCapture(event.pointerId); }} catch (_) {{}}
        const move = (moveEvent) => {{
          const width = applyWidth(index, startWidth + moveEvent.clientX - startX);
          saved[index] = width;
        }};
        const finish = () => {{
          grip.classList.remove("is-dragging");
          document.body.classList.remove("is-resizing-columns");
          try {{ localStorage.setItem(tableKey, JSON.stringify(saved)); }} catch (_) {{}}
          grip.removeEventListener("pointermove", move);
          grip.removeEventListener("pointerup", finish);
          grip.removeEventListener("pointercancel", finish);
        }};
        grip.addEventListener("pointermove", move);
        grip.addEventListener("pointerup", finish);
        grip.addEventListener("pointercancel", finish);
      }});

      grip.addEventListener("keydown", (event) => {{
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        event.preventDefault();
        const current = header.getBoundingClientRect().width;
        const width = applyWidth(index, current + (event.key === "ArrowRight" ? 16 : -16));
        saved[index] = width;
        try {{ localStorage.setItem(tableKey, JSON.stringify(saved)); }} catch (_) {{}}
      }});
    }});
  }});
}})();
</script>
</body></html>"""
