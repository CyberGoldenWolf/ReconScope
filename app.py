import streamlit as st
import base64
from pathlib import Path
import pandas as pd
import json
from datetime import datetime, timezone

from core.domain_validator import normalize_domain
from modules.dns_analysis import analyze_dns
from modules.rdap_intelligence import analyze_domain_registration
from modules.subdomain_discovery import (
    discover_subdomains,
    resolve_certificate_hostnames,
)
from modules.txt_intelligence import analyze_txt
from modules.email_security import analyze_email_security
from modules.certificate_transparency import analyze_certificates
from modules.asset_inventory import build_assessment_inventory
from modules.reporting import build_report_data, render_html_report, render_json_report
from modules.shodan_intelligence import analyze_shodan_assets
from core.assessment_runner import run_full_assessment


def _contact_display_rows(contact):
    """Build display rows without hiding repeated RDAP contact values."""
    contact = contact or {}
    emails = contact.get("emails") or ([contact.get("email")] if contact.get("email") else [])
    addresses = contact.get("addresses") or ([contact.get("mailing_address")] if contact.get("mailing_address") else [])
    phones = contact.get("phones") or []
    phone_values = [
        f"{item.get('type', 'phone')}: {item.get('number', '')}"
        for item in phones if item.get("number")
    ]
    if not phone_values and contact.get("phone"):
        phone_values.append(f"voice: {contact['phone']}")
    if not phone_values and contact.get("fax"):
        phone_values.append(f"fax: {contact['fax']}")
    return [
        ("Source", contact.get("source") or "RDAP (source not labelled)"),
        ("Name", contact.get("name") or "Not publicly available"),
        ("Organization", contact.get("organization") or "Not publicly available"),
        ("Email(s)", "\n".join(emails) or "Not publicly available"),
        ("Phone / Fax", "\n".join(phone_values) or "Not publicly available"),
        ("Mailing Address(es)", "\n".join(addresses) or "Not publicly available"),
    ]

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="ReconScope",
    page_icon=str(Path(__file__).parent / "assets" / "reconscope_icon.png"),
    layout="wide"
)

st.markdown(
    """
    <style>
    :root {
        --rs-bg: #10151d;
        --rs-panel: #171f2b;
        --rs-panel-raised: #1d2735;
        --rs-line: #2b3747;
        --rs-ink: #edf2f7;
        --rs-muted: #a7b2c2;
        --rs-orange: #f89d46;
        --rs-orange-hover: #ffb36b;
        --rs-input: #121a25;
    }

    .stApp, [data-testid="stAppViewContainer"] {
        background: var(--rs-bg);
        color: var(--rs-ink);
    }
    [data-testid="stHeader"] {
        background: rgba(16, 21, 29, 0.96);
    }
    [data-testid="stSidebar"], [data-testid="stSidebar"] > div {
        background: #141c27;
        border-right: 1px solid var(--rs-line);
    }
    .block-container {
        max-width: 1440px;
        padding-top: 2.1rem;
        padding-bottom: 3.5rem;
    }
    html, body, [class*="css"] {
        font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI",
                     Roboto, Helvetica, Arial, sans-serif;
        color: var(--rs-ink);
    }
    h1, h2, h3, h4, h5, h6 {
        color: var(--rs-ink) !important;
        letter-spacing: -0.025em;
        font-weight: 650;
    }
    p, label, [data-testid="stCaptionContainer"], [data-testid="stMarkdownContainer"] {
        color: var(--rs-muted);
    }
    a { color: #ffb36b !important; }
    .reconscope-brand {
        display: flex;
        align-items: center;
        gap: 0.85rem;
        padding: 0.25rem 0 1.35rem 0;
        margin-bottom: 1.2rem;
        border-bottom: 1px solid var(--rs-line);
    }
    .reconscope-brand-mark {
        display: block;
        width: 58px;
        height: 58px;
        flex: 0 0 58px;
        object-fit: cover;
        border-radius: 10px;
        border: 1px solid #394657;
        background: #10151d;
    }
    .reconscope-brand-copy {
        display: flex;
        flex-direction: column;
        gap: 0.12rem;
    }
    .reconscope-brand-name {
        color: #f5f7fa;
        font-size: 1.35rem;
        line-height: 1.2;
        font-weight: 720;
        letter-spacing: -0.04em;
    }
    .reconscope-brand-subtitle {
        color: #a7b2c2;
        font-size: 0.82rem;
    }
    .reconscope-brand-tag {
        margin-left: auto;
        padding: 0.35rem 0.6rem;
        border: 1px solid #80552f;
        border-radius: 5px;
        color: #ffc58f;
        background: #2b211a;
        font-size: 0.65rem;
        font-weight: 700;
        letter-spacing: 0.075em;
        white-space: nowrap;
    }
    [data-testid="stMetric"] {
        background: var(--rs-panel);
        border: 1px solid var(--rs-line);
        border-radius: 8px;
        padding: 0.85rem 1rem;
    }
    [data-testid="stMetricLabel"] { color: var(--rs-muted) !important; }
    [data-testid="stMetricValue"] { color: var(--rs-ink) !important; font-weight: 680; }
    [data-testid="stMetricDelta"] { color: #c4ceda !important; }

    .stButton button, .stDownloadButton button {
        min-height: 2.55rem;
        border-radius: 6px;
        font-weight: 600;
        transition: background-color 120ms ease, border-color 120ms ease;
    }
    .stButton button[kind="primary"] {
        background: var(--rs-orange);
        border: 1px solid var(--rs-orange);
        color: #21170f;
    }
    .stButton button[kind="primary"]:hover {
        background: var(--rs-orange-hover);
        border-color: var(--rs-orange-hover);
        color: #21170f;
    }
    .stDownloadButton button, .stButton button[kind="secondary"] {
        background: var(--rs-panel-raised);
        border: 1px solid #465365;
        color: var(--rs-ink);
    }
    .stDownloadButton button:hover, .stButton button[kind="secondary"]:hover {
        background: #273446;
        border-color: #728096;
        color: #ffffff;
    }
    [data-testid="stTextInput"] input,
    [data-testid="stTextArea"] textarea,
    [data-testid="stNumberInput"] input {
        background: var(--rs-input) !important;
        color: var(--rs-ink) !important;
        border: 1px solid #465365 !important;
        border-radius: 6px;
        caret-color: var(--rs-orange);
    }
    [data-testid="stTextInput"] input::placeholder,
    [data-testid="stTextArea"] textarea::placeholder {
        color: #8491a3 !important;
    }
    [data-testid="stTextInput"] input:focus,
    [data-testid="stTextArea"] textarea:focus {
        border-color: var(--rs-orange) !important;
        box-shadow: 0 0 0 1px var(--rs-orange) !important;
    }
    [data-testid="stSelectbox"] [data-baseweb="select"] > div,
    [data-testid="stMultiSelect"] [data-baseweb="select"] > div {
        background: var(--rs-input);
        border-color: #465365;
        color: var(--rs-ink);
    }
    [data-testid="stDataFrame"], [data-testid="stTable"] {
        border: 1px solid var(--rs-line);
        border-radius: 7px;
        overflow: hidden;
        background: var(--rs-panel);
    }
    [data-testid="stExpander"] {
        border: 1px solid var(--rs-line);
        border-radius: 7px;
        background: var(--rs-panel);
    }
    [data-testid="stExpander"] summary,
    [data-testid="stExpander"] summary p {
        color: var(--rs-ink) !important;
    }
    [data-testid="stAlert"] {
        border-radius: 7px;
        border: 1px solid var(--rs-line);
    }
    [data-testid="stRadio"] div[role="radiogroup"] { gap: 0.35rem; }
    [data-testid="stRadio"] label { border-radius: 5px; color: var(--rs-ink); }
    [data-testid="stCheckbox"] label p { color: var(--rs-ink) !important; }
    [data-testid="stProgress"] > div > div > div > div {
        background: var(--rs-orange);
    }
    hr { border-color: var(--rs-line); }
    code {
        color: #ffd09f;
        background: #222d3b;
        border: 1px solid #344153;
        border-radius: 4px;
    }
    pre {
        background: #111923 !important;
        border: 1px solid var(--rs-line) !important;
        border-radius: 7px !important;
    }
    [data-testid="stMarkdownContainer"] table {
        color: var(--rs-ink);
    }
    [data-testid="stMarkdownContainer"] th {
        background: #202b39;
        color: #f2f5f8;
    }
    [data-testid="stMarkdownContainer"] td {
        background: var(--rs-panel);
        color: #dce4ed;
    }
    @media (max-width: 640px) {
        .block-container { padding-left: 1rem; padding-right: 1rem; }
        .reconscope-brand-tag { display: none; }
        .reconscope-brand-subtitle { font-size: 0.74rem; }
    }

    /* Explicit contrast for Streamlit's button internals. */
    .stButton button[kind="primary"],
    .stButton button[kind="primary"] *,
    .stDownloadButton button,
    .stDownloadButton button *,
    .stButton button[kind="secondary"],
    .stButton button[kind="secondary"] * {
        color: #21170f !important;
        -webkit-text-fill-color: currentColor !important;
        opacity: 1 !important;
    }
    .stButton button[kind="primary"] {
        background: #f89d46 !important;
        border-color: #f89d46 !important;
    }
    .stButton button[kind="primary"]:hover {
        background: #ffb36b !important;
        border-color: #ffb36b !important;
    }
    .stDownloadButton button,
    .stButton button[kind="secondary"] {
        background: #263344 !important;
        border-color: #536276 !important;
        color: #f4f7fb !important;
    }
    .stDownloadButton button *,
    .stButton button[kind="secondary"] * {
        color: #f4f7fb !important;
        -webkit-text-fill-color: #f4f7fb !important;
    }

    /* Success/info callouts need readable text on their tinted surfaces. */
    [data-testid="stAlert"] p,
    [data-testid="stAlert"] span,
    [data-testid="stAlert"] div {
        color: inherit;
    }
    [data-testid="stAlert"][kind="success"] {
        background: #173326 !important;
        border-color: #286746 !important;
        color: #d9fbe7 !important;
    }
    [data-testid="stAlert"][kind="success"] * {
        color: #d9fbe7 !important;
    }

    /* Keep ReconScope dark-only and remove Streamlit's top chrome. */
    [data-testid="stHeader"],
    [data-testid="stToolbar"],
    #MainMenu,
    footer {
        display: none !important;
        visibility: hidden !important;
        height: 0 !important;
    }
    [data-testid="stAppViewContainer"] > .main {
        background: var(--rs-bg);
    }

    </style>
    """,
    unsafe_allow_html=True,
)

_brand_icon_path = Path(__file__).parent / "assets" / "reconscope_icon.png"
_brand_icon_data = base64.b64encode(_brand_icon_path.read_bytes()).decode("ascii")
st.markdown(
    f"""
    <div class="reconscope-brand">
        <img class="reconscope-brand-mark" src="data:image/png;base64,{_brand_icon_data}" alt="ReconScope Golden Retriever logo">
        <div class="reconscope-brand-copy">
            <div class="reconscope-brand-name">ReconScope</div>
            <div class="reconscope-brand-subtitle">Open-source domain and security intelligence platform</div>
        </div>
        <div class="reconscope-brand-tag">OPEN SOURCE TECHNOLOGY INTELLIGENCE</div>
    </div>
    """,
    unsafe_allow_html=True,
)


# --------------------------------------------------
# RECONNAISSANCE TARGET
# --------------------------------------------------

st.subheader("Reconnaissance Target")

def _clear_authorization_on_domain_edit():
    """Clear authorization only when the target value actually changes.

    Streamlit may commit a text input on blur (for example, when the user
    clicks the authorization checkbox). Comparing against the domain that
    was confirmed prevents that ordinary blur from clearing the first click.
    """
    current_domain = str(st.session_state.get("target_domain", "")).strip().lower()
    confirmed_domain = st.session_state.get("authorization_domain", "")
    if confirmed_domain and current_domain != confirmed_domain:
        st.session_state["authorization_confirmed"] = False
        st.session_state["authorization_domain"] = ""


def _record_authorization_change():
    """Bind an authorization confirmation to the currently entered domain."""
    if st.session_state.get("authorization_confirmed", False):
        st.session_state["authorization_domain"] = str(
            st.session_state.get("target_domain", "")
        ).strip().lower()
    else:
        st.session_state["authorization_domain"] = ""


st.session_state.setdefault("authorization_domain", "")

domain = st.text_input(
    "Target domain",
    placeholder="example.com",
    key="target_domain",
    on_change=_clear_authorization_on_domain_edit,
)

authorized = st.checkbox(
    "I confirm I own this domain or have permission to assess it.",
    key="authorization_confirmed",
    on_change=_record_authorization_change,
)

target = None

if authorized and domain:

    try:
        target = normalize_domain(domain)
        st.success(f"Target validated: {target}")

    except ValueError as error:
        st.error(str(error))

# Keep scan results separate for each target domain.
if target:
    previous_target = st.session_state.get("inventory_target")
    if previous_target != target:
        for key in (
            "pattern_discovery_results",
            "ct_hostnames",
            "ct_resolution_results",
            "asset_inventory",
            "asset_inventory_target",
            "asset_inventory_generated_at",
            "dns_report",
            "registration_report",
            "txt_report",
            "email_report",
            "certificate_report",
            "shodan_report",
            "shodan_report_target",
            "generated_assessment_report",
            "generated_assessment_report_target",
            "full_assessment_result",
            "full_assessment_result_target",
        ):
            st.session_state.pop(key, None)
        st.session_state["inventory_target"] = target


# --------------------------------------------------
# ONE-CLICK FULL ASSESSMENT
# --------------------------------------------------

st.subheader("Full Security Assessment")
st.caption(
    "Run all intelligence gathering tests at once, then generates HTML and JSON reports."
)

if st.button(
    "Run All Security Tests and Generate Reports",
    key="run_all_security_tests",
    type="primary",
    disabled=target is None,
    use_container_width=True,
):
    st.session_state.pop("generated_assessment_report", None)
    st.session_state.pop("generated_assessment_report_target", None)
    progress_bar = st.progress(0)
    progress_text = st.empty()
    retry_note = st.empty()

    def _update_assessment_progress(event):
        progress_bar.progress(min(1.0, event["index"] / event["total"]))
        progress_text.write(f"{event['step']}: {event['status'].replace('_', ' ').title()}")
        if event["step"] == "Certificate Transparency" and event["status"] == "retrying":
            retry_note.warning(event.get("detail") or "Retrying Certificate Transparency lookup.")

    with st.status("Running complete ReconScope assessment...", expanded=True) as status_box:
        try:
            result = run_full_assessment(target, progress_callback=_update_assessment_progress)
            st.session_state["full_assessment_result"] = result
            st.session_state["full_assessment_result_target"] = target
            st.session_state["generated_assessment_report"] = result["report_data"]
            st.session_state["generated_assessment_report_target"] = target
            status_box.update(label="Assessment and report generation finished", state="complete")
        except Exception as error:
            status_box.update(label="Assessment could not be completed", state="error")
            st.error(f"Unexpected assessment orchestration error: {type(error).__name__}")

full_result = st.session_state.get("full_assessment_result")
if (target and st.session_state.get("full_assessment_result_target") == target
        and isinstance(full_result, dict)):
    report_data = full_result.get("report_data") or {}
    summary = report_data.get("executive_summary") or {}
    st.caption(
        f"Latest automated assessment: {report_data.get('scan_completeness', 'Partial')} "
        f"| Completed modules: {summary.get('modules_completed', 0)}/{summary.get('modules_total', 0)}"
    )
    report_col1, report_col2 = st.columns(2)
    report_col1.download_button(
        "Download HTML Assessment Report",
        data=render_html_report(report_data),
        file_name=f"{target}_reconscope_assessment.html",
        mime="text/html",
        key="download_full_assessment_html",
        use_container_width=True,
    )
    report_col2.download_button(
        "Download JSON Assessment Report",
        data=render_json_report(report_data),
        file_name=f"{target}_reconscope_assessment.json",
        mime="application/json",
        key="download_full_assessment_json",
        use_container_width=True,
    )
    with st.expander("Automated assessment module status"):
        st.json(full_result.get("module_status", {}))

st.divider()


# --------------------------------------------------
# NAVIGATION
# --------------------------------------------------

workflow_steps = [
    "DNS Intelligence",
    "Technology Intelligence",
    "Email Security",
    "Certificate Transparency",
    "Subdomain Discovery",
    "Shodan Intelligence",
    "Asset Inventory",
    "Assessment Report",
]

st.markdown("### Assessment Workflow")
st.caption(
    "Run the checks in order. Certificate Transparency discoveries are "
    "then available to Subdomain Discovery, and Asset Inventory consolidates "
    "the results at the end. You can return to any section without losing "
    "your place when the app reruns."
)
active_section = st.radio(
    "Assessment section",
    workflow_steps,
    horizontal=True,
    key="active_section",
    label_visibility="collapsed",
)


# --------------------------------------------------
# DNS INTELLIGENCE
# --------------------------------------------------

if active_section == "DNS Intelligence":

    st.subheader("DNS Record Analysis")

    st.write(
        "Retrieve publicly available DNS records "
        "associated with the target domain."
    )

    if st.button(
        "Run DNS Analysis",
        key="dns_analysis_button",
        type="primary",
        disabled=target is None
    ):
        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Analyzing DNS records..."):
            st.session_state["dns_report"] = analyze_dns(target)


    results = st.session_state.get("dns_report")
    if results and st.session_state.get("inventory_target") == target:
        df = pd.DataFrame(results)
        found = sum(1 for item in results if item["status"] == "Found")
        col1, col2 = st.columns(2)
        col1.metric("Records Found", found)
        col2.metric("Record Types Checked", len(results))
        st.subheader("DNS Findings")
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button(
            "Download DNS Report",
            data=json.dumps(results, indent=4),
            file_name=f"{target}_dns_report.json",
            mime="application/json"
        )

    st.divider()
    st.subheader("Registrar Information")
    st.write(
        "Retrieve domain registration details from registry RDAP and, when advertised, "
        "related registrar RDAP services. Supplementary WHOIS data may also be queried."
    )
    if st.button(
        "Retrieve Registrar Information",
        key="registrar_information_button",
        disabled=target is None,
    ):
        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Retrieving registrar information from public registration services..."):
            st.session_state["registration_report"] = analyze_domain_registration(target)

    st.caption("This will make calls to related registrars directly.")
    registration = st.session_state.get("registration_report")
    if registration and registration.get("domain") == target:
        if registration.get("status") == "Retrieved":
            st.success("Registration information retrieved.")
        elif registration.get("status") == "Retrieved with warnings":
            st.warning("Registration information retrieved with some unavailable fields or lookup warnings.")
        else:
            st.warning("Registration information could not be fully retrieved.")

        st.subheader("Source Coverage")
        source_status = registration.get("source_status") or []
        if source_status:
            st.dataframe(pd.DataFrame(source_status), use_container_width=True, hide_index=True)
        else:
            st.caption("No source coverage details were returned.")

        st.subheader("Domain Information")
        info = [
            ("Registration Date", registration.get("registration_date") or "Not publicly available"),
            ("Expiration Date", registration.get("expiration_date") or "Not publicly available"),
            ("Updated On", registration.get("updated_on") or "Not publicly available"),
            ("Name Servers", ", ".join(registration.get("name_servers", [])) or "Not publicly available"),
        ]
        st.dataframe(pd.DataFrame(info, columns=["Field", "Value"]), use_container_width=True, hide_index=True)

        for title, key in (("Registrant Contact", "registrant_contact"), ("Technical Contact", "technical_contact")):
            contact = registration.get(key) or {}
            with st.expander(title, expanded=True):
                st.dataframe(pd.DataFrame(_contact_display_rows(contact), columns=["Field", "Value"]), use_container_width=True, hide_index=True)

        registrar_contact = registration.get("registrar_contact") or {}
        if registrar_contact:
            with st.expander("Registrar Contact", expanded=False):
                st.dataframe(pd.DataFrame(_contact_display_rows(registrar_contact), columns=["Field", "Value"]), use_container_width=True, hide_index=True)

        abuse = registration.get("registrar_abuse_contact") or {}
        if abuse:
            with st.expander("Registrar Abuse Contact", expanded=False):
                st.dataframe(pd.DataFrame(_contact_display_rows(abuse), columns=["Field", "Value"]), use_container_width=True, hide_index=True)

        other_contacts = registration.get("other_info_found_but_not_matched") or []
        st.subheader(f"Other info found but not matched ({len(other_contacts)})")
        if other_contacts:
            for index, contact in enumerate(other_contacts, start=1):
                roles = ", ".join(contact.get("roles") or ["unspecified"])
                with st.expander(f"Additional entry {index} — {roles}", expanded=False):
                    st.dataframe(pd.DataFrame(_contact_display_rows(contact), columns=["Field", "Value"]), use_container_width=True, hide_index=True)
        else:
            st.caption("No additional unmatched contact entries were returned by RDAP.")
        all_vcards = registration.get("all_vcard_contacts") or []
        st.caption(f"RDAP contact vCards retained: {len(all_vcards)} (including categorized and unmatched entries).")
        supplementary = registration.get("supplementary_source_data") or []
        if supplementary:
            with st.expander("Supplementary provider data", expanded=False):
                st.json(supplementary)

        st.subheader("Registrar Information")
        st.write(registration.get("registrar_name") or "Not publicly available")
        st.subheader("DNSSEC Information")
        st.write(f"Delegation Status: **{registration.get('dnssec', {}).get('delegation_status', 'Indeterminate')}**")
        if registration.get("dnssec", {}).get("ds_records"):
            st.code("\n".join(registration["dnssec"]["ds_records"]))
        for error in registration.get("errors", []):
            st.caption(f"Lookup note: {error}")
        st.download_button(
            "Download Domain Registration Report",
            data=json.dumps(registration, indent=2),
            file_name=f"{target}_registration_report.json",
            mime="application/json",
        )
    else:
        st.info("Select Retrieve Registrar Information to look up registration details. DNS Analysis runs independently.")


# --------------------------------------------------
# SUBDOMAIN DISCOVERY
# --------------------------------------------------

if active_section == "Subdomain Discovery":

    st.subheader("Subdomain Discovery")

    st.write(
        "Identify common organizational hostnames "
        "using a curated inventory of 200 DNS patterns."
    )

    if st.button(
        "Discover Subdomains",
        key="subdomain_discovery",
        type="primary",
        disabled=target is None
    ):

        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Checking hostname inventory..."):

            results = discover_subdomains(target)
            st.session_state['pattern_discovery_results'] = results
            # Retrieve hostnames previously discovered through Certificate Transparency.
            ct_hostnames = st.session_state.get("ct_hostnames", [])

            # Resolve certificate-discovered hostnames.
            ct_resolution_results = resolve_certificate_hostnames(ct_hostnames)
            st.session_state['ct_resolution_results'] = ct_resolution_results
        # Separate genuine findings and wildcard matches.
        found = [
            item for item in results
            if item["status"] == "Found"
        ]

        wildcard_matches = [
            item for item in results
            if item["status"] == "Wildcard match"
        ]

        wildcard_detected = any(
            item["wildcard_match"] for item in results
        )

        # Summary metrics.
        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Discovered Hostnames",
            len(found)
        )

        col2.metric(
            "Wildcard Matches",
            len(wildcard_matches)
        )

        col3.metric(
            "Patterns Checked",
            len(results)
        )

        # Wildcard detection status.
        st.subheader("Wildcard DNS Assessment")

        if wildcard_detected:

            st.warning(
                "Potential wildcard DNS detected. "
                "Some hostname results may be generated "
                "by wildcard DNS configuration."
            )

        else:

            st.success(
                "No matching wildcard DNS responses "
                "were identified by the detection heuristic."
            )

        # Display only discovered hostnames.
        st.subheader("Discovered Subdomains")

        if found:

            display_results = []

            for item in found:

                display_results.append({
                    "Hostname": item["hostname"],
                    "Category": item["category"],
                    "DNS Records": "; ".join(
                        f"{record['type']}: {record['value']}"
                        for record in item["records"]
                    )
                })

            df = pd.DataFrame(display_results)

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "Download Discovered Subdomains",
                data=json.dumps(found, indent=4),
                file_name=f"{target}_subdomains.json",
                mime="application/json"
            )

        else:

            st.info(
                "No matching DNS records were discovered "
                "in the hostname inventory."
            )

        # Keep wildcard matches separately visible.
        if wildcard_matches:

            with st.expander(
                "Review wildcard-matched hostnames"
            ):

                wildcard_data = []

                for item in wildcard_matches:

                    wildcard_data.append({
                        "Hostname": item["hostname"],
                        "Category": item["category"]
                    })

                st.dataframe(
                    pd.DataFrame(wildcard_data),
                    use_container_width=True,
                    hide_index=True
                )
                
        st.divider()
        st.subheader("Certificate-Discovered Hostnames")

        if ct_hostnames:
            st.caption(
                f"Checking {len(ct_hostnames)} hostnames discovered through "
                "Certificate Transparency."
            )

            resolved_ct = [
                item for item in ct_resolution_results
                if item["status"] == "Resolves"
            ]

            st.metric(
                "Certificate Hostnames Resolving in DNS",
                len(resolved_ct)
            )

            if resolved_ct:
                ct_rows = []

                for item in resolved_ct:
                    ct_rows.append({
                        "Hostname": item["hostname"],
                        "A Records": "; ".join(item["records"].get("A", [])),
                        "AAAA Records": "; ".join(item["records"].get("AAAA", [])),
                        "CNAME Records": "; ".join(item["records"].get("CNAME", [])),
                    })

                st.dataframe(
                    pd.DataFrame(ct_rows),
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info(
                    "No certificate-discovered hostnames currently resolved."
                )

        else:
            st.info(
                "No Certificate Transparency results available yet. "
                "Run Certificate Transparency discovery first."
            )

        st.info(
            "DNS records do not establish service availability "
            "or vulnerability. Wildcard detection is heuristic "
            "and may produce false positives or negatives."
        )


# --------------------------------------------------
# TECHNOLOGY INTELLIGENCE
# --------------------------------------------------


if active_section == "Technology Intelligence":
    st.subheader("All Published TXT Records")
    st.write(
        "All publicly published root-domain TXT records are displayed. "
        "Recognized technology indicators are highlighted."
    )

    if st.button(
        "Analyze TXT Records",
        key="txt_analysis",
        type="primary",
        disabled=target is None,
    ):
        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Retrieving published TXT records..."):
            report = analyze_txt(target)
            st.session_state["txt_report"] = report

        records = report["txt_records"]

        col1, col2 = st.columns(2)
        col1.metric("TXT Records Found", report["record_count"])
        col2.metric("Records With Indicators", report["matched_count"])

        st.divider()

        if records:
            for index, item in enumerate(records, start=1):
                if item["matched"]:
                    indicator_names = ", ".join(
                        match["name"] for match in item["indicators"]
                    )

                    st.success(
                        f"**TXT Record {index} — {indicator_names}**\n\n"
                        f"{item['record']}"
                    )
                else:
                    st.code(item["record"])

        else:
            st.info("No published root-domain TXT records were found.")

        st.download_button(
            "Download TXT Intelligence Report",
            data=json.dumps(report, indent=4),
            file_name=f"{target}_txt_intelligence.json",
            mime="application/json",
        )

        st.caption(
            "Highlighted records indicate possible technology "
            "relationships. They do not confirm active product usage."
        )

# --------------------------------------------------
# Email Srcurity
# --------------------------------------------------

if active_section == "Email Security":
    st.subheader("Email Security Assessment")
    st.write(
        "Review publicly published SPF, DMARC, and DKIM DNS "
        "configuration for the authorized domain."
    )

    if st.button(
        "Run Email Security Assessment",
        key="email_security_analysis",
        type="primary",
        disabled=target is None,
    ):
        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Assessing email security DNS configuration..."):
            report = analyze_email_security(target)
            st.session_state["email_report"] = report

        st.subheader("SPF Analysis")
        spf = report["spf"]

        if spf["records"]:
            for record in spf["records"]:
                st.code(record)

            st.metric(
                "Estimated SPF DNS Lookup Mechanisms",
                spf["lookup_count"],
            )
        else:
            st.warning("No SPF record found.")

        for finding in spf["findings"]:
            if finding["severity"] == "High":
                st.error(f"**{finding['title']}**\n\n{finding['description']}")
            elif finding["severity"] == "Warning":
                st.warning(f"**{finding['title']}**\n\n{finding['description']}")
            else:
                st.info(f"**{finding['title']}**\n\n{finding['description']}")

        st.divider()
        st.subheader("DMARC Analysis")
        dmarc = report["dmarc"]

        if dmarc["record"]:
            st.code(dmarc["record"])

            col1, col2, col3 = st.columns(3)
            col1.metric("Policy", dmarc["tags"].get("p", "Not specified"))
            col2.metric("Subdomain Policy", dmarc["tags"].get("sp", "Not specified"))
            col3.metric("Percentage", dmarc["tags"].get("pct", "100 (default)"))
        else:
            st.warning("No DMARC record found.")

        for finding in dmarc["findings"]:
            if finding["severity"] == "High":
                st.error(f"**{finding['title']}**\n\n{finding['description']}")
            elif finding["severity"] == "Warning":
                st.warning(f"**{finding['title']}**\n\n{finding['description']}")
            else:
                st.info(f"**{finding['title']}**\n\n{finding['description']}")

        st.divider()
        st.subheader("DKIM Discovery")
        dkim = report["dkim"]

        st.caption(
            f"Common selectors checked: {dkim['selectors_checked']}"
        )

        if dkim["discovered"]:
            dkim_rows = []

            for item in dkim["discovered"]:
                dkim_rows.append({
                    "Selector": item["selector"],
                    "Hostname": item["hostname"],
                    "Key Type": item["key_type"],
                    "Key Revoked": item["key_revoked"],
                })

            st.dataframe(
                pd.DataFrame(dkim_rows),
                use_container_width=True,
                hide_index=True,
            )

            with st.expander("View discovered DKIM records"):
                for item in dkim["discovered"]:
                    st.markdown(f"**{item['selector']}**")
                    st.code(item["record"])
        else:
            st.info(
                "No DKIM records were discovered using the common "
                "selector list. Custom selectors may still exist."
            )

        st.divider()

        st.download_button(
            "Download Email Security Report",
            data=json.dumps(report, indent=4),
            file_name=f"{target}_email_security_report.json",
            mime="application/json",
        )

        st.caption(
            "This is a passive DNS assessment. Findings indicate "
            "published configuration and do not prove email delivery "
            "behavior or complete protection."
        )
# --------------------------------------------------
# Cerificate Security
# --------------------------------------------------


if active_section == "Certificate Transparency":
    st.subheader("Certificate Transparency Intelligence")
    st.write(
        "Discover hostnames appearing in publicly logged TLS certificates."
    )

    if st.button(
        "Search Certificate Transparency Logs",
        key="certificate_transparency",
        type="primary",
        disabled=target is None,
    ):
        report = None

        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Searching public certificate transparency logs..."):
            try:
                report = analyze_certificates(target)
                if not isinstance(report, dict):
                    raise ValueError("The Certificate Transparency module returned an invalid report.")

                st.session_state["certificate_report"] = report
                hostnames = report.get("unique_hostnames") or []
                st.session_state["ct_hostnames"] = hostnames

                if not hostnames:
                    # Do not present an empty result as proof that no certificates exist.
                    st.session_state["ct_resolution_results"] = []
                else:
                    with st.spinner("Resolving discovered hostnames..."):
                        resolution_results = resolve_certificate_hostnames(hostnames)
                        st.session_state["ct_resolution_results"] = resolution_results

            except Exception as error:
                st.session_state["certificate_report"] = None
                st.session_state["ct_hostnames"] = []
                st.session_state["ct_resolution_results"] = []
                st.error(
                    "The Certificate Transparency search could not be completed. "
                    "Please try again."
                )
                st.caption(f"Technical detail: {type(error).__name__}: {error}")
                report = None

        if report is not None:
            hostnames = report.get("unique_hostnames") or []
            errors = report.get("errors") or []
            certificate_records = report.get("certificate_hostname_records") or []
            retrieved_count = report.get("certificate_records_retrieved", 0)

            col1, col2, col3 = st.columns(3)
            col1.metric("Unique Hostnames", len(hostnames))
            col2.metric("Certificate Records", retrieved_count)
            col3.metric(
                "Wildcard Certificate Records",
                report.get("wildcard_certificate_records", 0),
            )

            if not hostnames:
                st.warning(
                    "That's strange, this should pick up at least one certificate, "
                    "please try again."
                )
                if errors:
                    with st.expander("Why the lookup may have returned no results"):
                        st.write(
                            "The certificate lookup reported one or more problems. "
                            "A zero-result response should not be treated as confirmation "
                            "that no certificates exist."
                        )
                        for error in errors:
                            st.write(f"- {error}")
                else:
                    st.caption(
                        "The service returned no matching hostnames and did not report "
                        "an explicit error. This may be a temporary or incomplete response."
                    )
            elif errors:
                st.warning(
                    "Some Certificate Transparency queries reported errors. "
                    "The results below may be incomplete."
                )
                with st.expander("View Certificate Transparency lookup warnings"):
                    for error in errors:
                        st.write(f"- {error}")

            st.divider()
            st.subheader("Discovered Hostnames")

            if hostnames:
                st.dataframe(
                    pd.DataFrame([{"Hostname": hostname} for hostname in hostnames]),
                    use_container_width=True,
                    hide_index=True,
                )

                st.download_button(
                    "Download Discovered Hostnames",
                    data=json.dumps(hostnames, indent=4),
                    file_name=f"{target}_certificate_hostnames.json",
                    mime="application/json",
                )

            st.divider()
            st.subheader("Certificate Details")

            certificate_rows = []
            for item in certificate_records:
                certificate_rows.append({
                    "Hostname": item.get("hostname"),
                    "Wildcard Certificate": item.get("wildcard_certificate"),
                    "Certificate ID": item.get("certificate_id"),
                    "Issuer": item.get("issuer"),
                    "Common Name": item.get("common_name"),
                    "Valid From": item.get("not_before"),
                    "Valid Until": item.get("not_after"),
                    "Logged At": item.get("logged_at"),
                })

            if certificate_rows:
                st.dataframe(
                    pd.DataFrame(certificate_rows),
                    use_container_width=True,
                    hide_index=True,
                )
            elif hostnames:
                st.info("Hostnames were returned, but no certificate detail rows were available.")

            st.divider()
            st.subheader("Certificate-Discovered Hostname Resolution")
            st.write(
                "Attempt public DNS resolution for each hostname "
                "discovered through Certificate Transparency."
            )

            if hostnames:
                resolution_results = st.session_state.get("ct_resolution_results") or []

                resolves = [
                    item for item in resolution_results
                    if item.get("status") == "Resolves"
                ]
                not_resolving = [
                    item for item in resolution_results
                    if item.get("status") == "Does not resolve"
                ]
                dns_errors = [
                    item for item in resolution_results
                    if item.get("status") == "DNS error"
                ]

                col1, col2, col3 = st.columns(3)
                col1.metric("Resolves", len(resolves))
                col2.metric("Does Not Resolve", len(not_resolving))
                col3.metric("DNS Errors", len(dns_errors))

                if resolves:
                    resolved_rows = []
                    for item in resolves:
                        records = item.get("records") or {}
                        resolved_rows.append({
                            "Hostname": item.get("hostname"),
                            "A Records": "; ".join(records.get("A", [])),
                            "AAAA Records": "; ".join(records.get("AAAA", [])),
                            "CNAME Records": "; ".join(records.get("CNAME", [])),
                        })

                    st.dataframe(
                        pd.DataFrame(resolved_rows),
                        use_container_width=True,
                        hide_index=True,
                    )

                if not_resolving:
                    with st.expander(
                        f"Review hostnames that do not resolve ({len(not_resolving)})"
                    ):
                        st.dataframe(
                            pd.DataFrame([
                                {"Hostname": item.get("hostname")}
                                for item in not_resolving
                            ]),
                            use_container_width=True,
                            hide_index=True,
                        )

                if dns_errors:
                    with st.expander(f"Review DNS errors ({len(dns_errors)})"):
                        st.dataframe(
                            pd.DataFrame([
                                {
                                    "Hostname": item.get("hostname"),
                                    "Errors": "; ".join(item.get("errors") or []),
                                }
                                for item in dns_errors
                            ]),
                            use_container_width=True,
                            hide_index=True,
                        )

                st.download_button(
                    "Download Hostname Resolution Report",
                    data=json.dumps(resolution_results, indent=4),
                    file_name=f"{target}_ct_dns_resolution.json",
                    mime="application/json",
                )
            else:
                st.info(
                    "Hostname resolution was skipped because the certificate "
                    "lookup did not return any hostnames."
                )

            st.download_button(
                "Download Full Certificate Report",
                data=json.dumps(report, indent=4),
                file_name=f"{target}_certificate_report.json",
                mime="application/json",
            )

            st.caption(
                "Certificate Transparency records show publicly logged "
                "certificates. DNS resolution indicates current DNS responses, "
                "not whether a service is active or secure."
            )


# --------------------------------------------------
# SHODAN INTELLIGENCE
# --------------------------------------------------

if active_section == "Shodan Intelligence":
    st.subheader("Shodan Internet Exposure Intelligence")
    st.write(
        "Enrich public IPv4 addresses already discovered by ReconScope with "
        "information from Shodan InternetDB's existing index. This does not "
        "scan ports or connect to the discovered services."
    )
    st.info(
        "This lookup sends eligible public IPv4 addresses to Shodan InternetDB. "
        "Results are previously indexed observations and may be incomplete or stale."
    )

    dns_report = st.session_state.get("dns_report") or []
    inventory_data = build_assessment_inventory(
        domain=target or "",
        dns_report=dns_report,
        pattern_results=st.session_state.get("pattern_discovery_results"),
        ct_hostnames=st.session_state.get("ct_hostnames"),
        ct_resolution_results=st.session_state.get("ct_resolution_results"),
    ) if target else {}
    hostname_inventory = inventory_data.get("hostname_inventory", [])

    from modules.shodan_intelligence import collect_public_ipv4s
    eligible_ips = collect_public_ipv4s(dns_report, hostname_inventory)

    metric_cols = st.columns(3)
    metric_cols[0].metric("Eligible Public IPv4 Addresses", len(eligible_ips))
    metric_cols[1].metric("Maximum Lookups Per Run", 25)
    metric_cols[2].metric(
        "Previously Retrieved Results",
        len((st.session_state.get("shodan_report") or {}).get("results", []))
        if st.session_state.get("shodan_report_target") == target else 0,
    )

    if st.button(
        "Run Shodan Intelligence",
        key="run_shodan_intelligence",
        type="primary",
        disabled=target is None,
    ):
        st.session_state.pop("generated_assessment_report", None)
        st.session_state.pop("generated_assessment_report_target", None)
        with st.spinner("Retrieving previously indexed Shodan information..."):
            report = analyze_shodan_assets(
                dns_report=dns_report,
                hostname_inventory=hostname_inventory,
            )
        st.session_state["shodan_report"] = report
        st.session_state["shodan_report_target"] = target

    if target is None:
        st.info("Validate the target domain and confirm the assessment scope first.")
    elif not eligible_ips:
        st.info(
            "No eligible public IPv4 addresses are available yet. Run DNS "
            "Intelligence and, if applicable, Subdomain Discovery or Certificate "
            "Transparency hostname resolution first."
        )

    shodan_report = st.session_state.get("shodan_report")
    if (
        st.session_state.get("shodan_report_target") == target
        and isinstance(shodan_report, dict)
    ):
        st.divider()
        st.subheader("Shodan InternetDB Results")
        st.caption(
            f"Status: {shodan_report.get('status', 'Unknown')} | "
            f"Checked (UTC): {shodan_report.get('checked_at_utc', 'Unknown')} | "
            f"IPs queried: {shodan_report.get('ips_queried', 0)}"
        )

        results = shodan_report.get("results") or []
        if results:
            rows = []
            for item in results:
                rows.append({
                    "IP Address": item.get("ip"),
                    "Status": item.get("status"),
                    "Observed Ports": ", ".join(map(str, item.get("ports", []))),
                    "Indexed Hostnames": ", ".join(item.get("hostnames", [])),
                    "CPE / Software": ", ".join(item.get("cpes", [])),
                    "Tags": ", ".join(item.get("tags", [])),
                    "Reported CVE IDs": ", ".join(item.get("vulns", [])),
                })
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            for item in results:
                with st.expander(f"Details for {item.get('ip')}"):
                    st.write(f"**Observed ports:** {', '.join(map(str, item.get('ports', []))) or 'None reported'}")
                    st.write(f"**Hostnames:** {', '.join(item.get('hostnames', [])) or 'None reported'}")
                    st.write(f"**CPEs:** {', '.join(item.get('cpes', [])) or 'None reported'}")
                    st.write(f"**Tags:** {', '.join(item.get('tags', [])) or 'None reported'}")
                    st.write(f"**Provider-reported CVE identifiers:** {', '.join(item.get('vulns', [])) or 'None reported'}")
        else:
            st.info("Shodan did not return indexed service data for the queried addresses.")

        errors = shodan_report.get("errors") or []
        if errors:
            st.warning("Some Shodan lookups could not be completed.")
            st.dataframe(pd.DataFrame(errors), use_container_width=True, hide_index=True)

        st.download_button(
            "Download Shodan Intelligence Report",
            data=json.dumps(shodan_report, indent=4),
            file_name=f"{target}_shodan_intelligence.json",
            mime="application/json",
            key="download_shodan_intelligence",
        )

        with st.expander("Data interpretation and limitations"):
            for limitation in shodan_report.get("limitations", []):
                st.write(f"- {limitation}")


# ASSET INVENTORY
# --------------------------------------------------

if active_section == "Asset Inventory":
    st.subheader("Unified Assessment Inventory")
    st.write(
        "A consolidated, read-only view of domain DNS records, technology "
        "indicators, email security configuration, and discovered hostnames."
    )

    dns_report = st.session_state.get("dns_report")
    txt_report = st.session_state.get("txt_report")
    email_report = st.session_state.get("email_report")
    certificate_report = st.session_state.get("certificate_report")
    pattern_results = st.session_state.get("pattern_discovery_results")
    ct_hostnames = st.session_state.get("ct_hostnames")
    ct_resolution_results = st.session_state.get("ct_resolution_results")

    if st.button(
        "Build / Refresh Assessment Inventory",
        key="build_asset_inventory",
        type="primary",
        disabled=target is None,
    ):
        assessment = build_assessment_inventory(
            domain=target,
            dns_report=dns_report,
            registration_report=st.session_state.get("registration_report"),
            shodan_report=(st.session_state.get("shodan_report") if st.session_state.get("shodan_report_target") == target else None),
            txt_report=txt_report,
            email_report=email_report,
            certificate_report=certificate_report,
            pattern_results=pattern_results,
            ct_hostnames=ct_hostnames,
            ct_resolution_results=ct_resolution_results,
        )
        st.session_state["asset_inventory"] = assessment
        st.session_state["asset_inventory_target"] = target
        st.session_state["asset_inventory_generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    assessment = st.session_state.get("asset_inventory")
    inventory_target = st.session_state.get("asset_inventory_target")
    generated_at = st.session_state.get("asset_inventory_generated_at")

    if inventory_target == target and isinstance(assessment, dict):
        hostname_inventory = assessment.get("hostname_inventory", [])
        dns_records = assessment.get("domain_intelligence", {}).get("dns_records", [])
        registration = assessment.get("domain_intelligence", {}).get("registration", {})
        txt_records = assessment.get("technology_intelligence", {}).get("txt_records", [])
        email = assessment.get("email_security", {})
        module_status = assessment.get("module_status", {})

        st.caption(
            f"Assessment status: {assessment.get('scan_completeness', 'Partial')} "
            f"| Generated (UTC): {generated_at or 'Unknown'}"
        )

        status_cols = st.columns(6)
        status_items = [
            ("DNS Intelligence", "dns_intelligence"),
            ("Technology Intelligence", "technology_intelligence"),
            ("Email Security", "email_security"),
            ("Certificate Transparency", "certificate_transparency"),
            ("Subdomain Discovery", "subdomain_discovery"),
            ("Shodan Intelligence", "shodan_intelligence"),
        ]
        for col, (label, key) in zip(status_cols, status_items):
            col.metric(label, module_status.get(key, "Not run"))

        matched_txt_count = sum(1 for item in txt_records if item.get("matched"))
        dkim_count = len((email.get("dkim") or {}).get("discovered", []))
        resolving_count = sum(1 for item in hostname_inventory if item.get("dns_status") == "Resolves")
        multi_source_count = sum(1 for item in hostname_inventory if len(item.get("discovery_sources", [])) > 1)

        metric_cols = st.columns(4)
        metric_cols[0].metric("DNS Findings", len(dns_records))
        metric_cols[1].metric("TXT Indicators", matched_txt_count)
        metric_cols[2].metric("DKIM Selectors", dkim_count)
        metric_cols[3].metric("Discovered Hostnames", len(hostname_inventory))

        st.divider()
        st.subheader("Domain & DNS Intelligence")
        with st.expander(f"DNS Records ({len(dns_records)})", expanded=True):
            if dns_records:
                st.dataframe(pd.DataFrame(dns_records), use_container_width=True, hide_index=True)
            else:
                st.info("DNS Intelligence has not been run for this target.")

        with st.expander("Domain Registration Intelligence", expanded=False):
            if registration:
                st.write(f"**Registration status:** {registration.get('status', 'Unknown')}")
                source_status = registration.get("source_status") or []
                if source_status:
                    st.markdown("**Source Coverage**")
                    st.dataframe(pd.DataFrame(source_status), use_container_width=True, hide_index=True)
                st.dataframe(pd.DataFrame([
                    ("Registration Date", registration.get("registration_date") or "Not publicly available"),
                    ("Expiration Date", registration.get("expiration_date") or "Not publicly available"),
                    ("Updated On", registration.get("updated_on") or "Not publicly available"),
                    ("Name Servers", ", ".join(registration.get("name_servers", [])) or "Not publicly available"),
                    ("Registrar", registration.get("registrar_name") or "Not publicly available"),
                    ("DNSSEC Delegation Status", (registration.get("dnssec") or {}).get("delegation_status", "Indeterminate")),
                ], columns=["Field", "Value"]), use_container_width=True, hide_index=True)
                for label, key in (("Registrant Contact", "registrant_contact"), ("Technical Contact", "technical_contact")):
                    contact = registration.get(key) or {}
                    st.markdown(f"**{label}**")
                    st.dataframe(pd.DataFrame(_contact_display_rows(contact), columns=["Field", "Value"]), use_container_width=True, hide_index=True)
                registrar_contact = registration.get("registrar_contact") or {}
                if registrar_contact:
                    st.markdown("**Registrar Contact**")
                    st.dataframe(pd.DataFrame(_contact_display_rows(registrar_contact), columns=["Field", "Value"]), use_container_width=True, hide_index=True)
                abuse = registration.get("registrar_abuse_contact") or {}
                if abuse:
                    st.markdown("**Registrar Abuse Contact**")
                    st.dataframe(pd.DataFrame(_contact_display_rows(abuse), columns=["Field", "Value"]), use_container_width=True, hide_index=True)
                other_contacts = registration.get("other_info_found_but_not_matched") or []
                st.markdown(f"**Other info found but not matched ({len(other_contacts)})**")
                for index, contact in enumerate(other_contacts, start=1):
                    roles = ", ".join(contact.get("roles") or ["unspecified"])
                    st.markdown(f"*Additional entry {index} — {roles}*")
                    st.dataframe(pd.DataFrame(_contact_display_rows(contact), columns=["Field", "Value"]), use_container_width=True, hide_index=True)
                supplementary = registration.get("supplementary_source_data") or []
                if supplementary:
                    with st.expander("Supplementary provider data", expanded=False):
                        st.json(supplementary)
                for error in registration.get("errors", []):
                    st.caption(f"Lookup note: {error}")
            else:
                st.info("Domain Registration Intelligence has not been run for this target.")

        st.divider()
        st.subheader("Technology Intelligence")
        with st.expander(f"Published TXT Records ({len(txt_records)})", expanded=True):
            if txt_records:
                for index, item in enumerate(txt_records, start=1):
                    record_name = item.get("record_name") or item.get("name") or target
                    title = f"{record_name} — TXT record {index}"
                    if item.get("matched"):
                        indicators = ", ".join(
                            match.get("name", "Unknown") for match in item.get("indicators", [])
                        )
                        st.markdown(f"**{title}** · Matched: {indicators}")
                    else:
                        st.markdown(f"**{title}**")
                    st.code(item.get("record", ""))
            else:
                st.info("Technology Intelligence has not been run, or no TXT records were returned.")

        st.divider()
        st.subheader("Email Security Intelligence")
        if email.get("spf") or email.get("dmarc") or email.get("dkim"):
            spf = email.get("spf") or {}
            dmarc = email.get("dmarc") or {}
            dkim = email.get("dkim") or {}
            email_cols = st.columns(3)
            email_cols[0].metric("SPF", spf.get("status", "Not available"))
            email_cols[1].metric("DMARC", dmarc.get("status", "Not available"))
            email_cols[2].metric("DKIM", dkim.get("status", "Not available"))

            with st.expander("SPF Configuration", expanded=True):
                for record in spf.get("records", []):
                    st.code(record)
                if not spf.get("records"):
                    st.info("No SPF record was reported.")
                for finding in spf.get("findings", []):
                    st.markdown(f"**{finding.get('severity', 'Info')}: {finding.get('title', '')}** — {finding.get('description', '')}")

            with st.expander("DMARC Configuration", expanded=True):
                if dmarc.get("record"):
                    st.code(dmarc["record"])
                    st.json(dmarc.get("tags", {}))
                else:
                    st.info("No DMARC record was reported.")
                for finding in dmarc.get("findings", []):
                    st.markdown(f"**{finding.get('severity', 'Info')}: {finding.get('title', '')}** — {finding.get('description', '')}")

            with st.expander(f"DKIM Discovery ({dkim_count} selectors)", expanded=False):
                discovered = dkim.get("discovered", [])
                if discovered:
                    st.dataframe(pd.DataFrame([{
                        "Selector": item.get("selector"),
                        "Hostname": item.get("hostname"),
                        "Key Type": item.get("key_type"),
                        "Key Revoked": item.get("key_revoked"),
                    } for item in discovered]), use_container_width=True, hide_index=True)
                    for item in discovered:
                        st.caption(item.get("hostname", ""))
                        st.code(item.get("record", ""))
                else:
                    st.info("No records were discovered using the configured common selector list.")
        else:
            st.info("Email Security has not been run for this target.")

        st.divider()
        st.subheader("Certificate Transparency Evidence")
        ct_records = assessment.get("certificate_transparency", {}).get("certificate_hostname_records", [])
        with st.expander(f"Certificate hostname records ({len(ct_records)})", expanded=False):
            if ct_records:
                st.dataframe(pd.DataFrame([{
                    "Hostname": item.get("hostname"),
                    "Wildcard Certificate": item.get("wildcard_certificate"),
                    "Certificate ID": item.get("certificate_id"),
                    "Issuer": item.get("issuer"),
                    "Common Name": item.get("common_name"),
                    "Valid From": item.get("not_before"),
                    "Valid Until": item.get("not_after"),
                    "Logged At": item.get("logged_at"),
                } for item in ct_records]), use_container_width=True, hide_index=True)
            else:
                st.info("Certificate Transparency has not been run, or no certificate hostname records were returned.")

        st.divider()
        st.subheader("Discovered Hostname Inventory")
        if hostname_inventory:
            inventory_rows = [{
                "Hostname": item["hostname"],
                "Discovery Sources": ", ".join(item.get("discovery_sources", [])),
                "DNS Status": item.get("dns_status", "Not checked"),
                "DNS Records": "; ".join(item.get("dns_records", [])),
            } for item in hostname_inventory]
            inventory_df = pd.DataFrame(inventory_rows)
            search_term = st.text_input("Search hostnames", placeholder="e.g. vpn, mail, api", key="inventory_search").strip().lower()
            source_options = sorted({source for item in hostname_inventory for source in item.get("discovery_sources", [])})
            selected_source = st.selectbox("Discovery source", ["All sources"] + source_options, key="inventory_source_filter")
            status_options = sorted({item.get("dns_status", "Not checked") for item in hostname_inventory})
            selected_status = st.selectbox("DNS status", ["All statuses"] + status_options, key="inventory_status_filter")

            filtered_df = inventory_df.copy()
            if search_term:
                filtered_df = filtered_df[filtered_df["Hostname"].str.lower().str.contains(search_term, regex=False)]
            if selected_source != "All sources":
                filtered_df = filtered_df[filtered_df["Discovery Sources"].str.contains(selected_source, regex=False)]
            if selected_status != "All statuses":
                filtered_df = filtered_df[filtered_df["DNS Status"] == selected_status]
            st.caption(f"Showing {len(filtered_df)} of {len(inventory_df)} hostnames")
            st.dataframe(filtered_df, use_container_width=True, hide_index=True)
        else:
            st.info("No hostname discoveries are available yet. Run Certificate Transparency and Subdomain Discovery.")

        export_report = {
            "target": target,
            "generated_at_utc": generated_at,
            "assessment": assessment,
        }
        st.download_button(
            "Download Complete Assessment Inventory (JSON)",
            data=json.dumps(export_report, indent=4),
            file_name=f"{target}_assessment_inventory.json",
            mime="application/json",
        )
        if hostname_inventory:
            export_df = pd.DataFrame([{
                "Target Domain": target,
                "Inventory Generated At (UTC)": generated_at or "",
                "Hostname": item["hostname"],
                "Discovery Sources": ", ".join(item.get("discovery_sources", [])),
                "DNS Status": item.get("dns_status", "Not checked"),
                "DNS Records": "; ".join(item.get("dns_records", [])),
            } for item in hostname_inventory])
            st.download_button(
                "Download Hostname Inventory (CSV)",
                data=export_df.to_csv(index=False),
                file_name=f"{target}_hostname_inventory.csv",
                mime="text/csv",
            )
    else:
        st.info(
            "Run the individual intelligence modules, then build the assessment "
            "inventory. Any sections not yet scanned will be clearly marked as unavailable."
        )


# --------------------------------------------------
# ASSESSMENT REPORT
# --------------------------------------------------

if active_section == "Assessment Report":
    st.subheader("Assessment Report")
    st.write(
        "Generate a portable report from the results collected for the "
        "currently selected target. Reports can be generated from partial "
        "assessments; missing modules are identified explicitly."
    )

    if target is None:
        st.info("Validate the target domain and confirm the assessment scope to continue.")
    else:
        report_inputs = {
            "dns_report": st.session_state.get("dns_report"),
            "registration_report": st.session_state.get("registration_report"),
            "shodan_report": (st.session_state.get("shodan_report") if st.session_state.get("shodan_report_target") == target else None),
            "txt_report": st.session_state.get("txt_report"),
            "email_report": st.session_state.get("email_report"),
            "certificate_report": st.session_state.get("certificate_report"),
            "pattern_results": st.session_state.get("pattern_discovery_results"),
            "ct_hostnames": st.session_state.get("ct_hostnames"),
            "ct_resolution_results": st.session_state.get("ct_resolution_results"),
        }

        completed_modules = sum(
            value is not None
            for value in (
                report_inputs["dns_report"],
                report_inputs["txt_report"],
                report_inputs["email_report"],
                report_inputs["certificate_report"],
                report_inputs["pattern_results"],
                report_inputs["shodan_report"],
            )
        )

        st.metric("Modules with collected results", f"{completed_modules}/6")
        if completed_modules < 6:
            st.warning(
                "This will be a partial assessment. The report will list "
                "modules that have not yet been run."
            )

        if st.button(
            "Generate Assessment Reports",
            key="generate_assessment_reports",
            type="primary",
        ):
            assessment = build_assessment_inventory(
                domain=target,
                **report_inputs,
            )
            report_data = build_report_data(assessment)
            st.session_state["generated_assessment_report"] = report_data
            st.session_state["generated_assessment_report_target"] = target

        report_data = st.session_state.get("generated_assessment_report")
        report_target = st.session_state.get("generated_assessment_report_target")

        if report_target == target and isinstance(report_data, dict):
            summary = report_data.get("executive_summary", {})
            st.divider()
            st.subheader("Report Summary")
            metric_cols = st.columns(4)
            metric_cols[0].metric(
                "Assessment Status",
                report_data.get("scan_completeness", "Partial"),
            )
            metric_cols[1].metric(
                "DNS Records",
                summary.get("dns_records_reported", 0),
            )
            metric_cols[2].metric(
                "Technology Matches",
                summary.get("technology_indicator_matches", 0),
            )
            metric_cols[3].metric(
                "Discovered Hostnames",
                summary.get("discovered_hostnames", 0),
            )

            st.caption(
                f"Generated (UTC): {report_data.get('generated_at_utc', 'Unknown')}"
            )
            st.download_button(
                "Download HTML Assessment Report",
                data=render_html_report(report_data),
                file_name=f"{target}_reconscope_assessment.html",
                mime="text/html",
                key="download_assessment_html",
            )
            st.download_button(
                "Download JSON Assessment Report",
                data=render_json_report(report_data),
                file_name=f"{target}_reconscope_assessment.json",
                mime="application/json",
                key="download_assessment_json",
            )
            with st.expander("View included module status"):
                st.json(report_data.get("module_status", {}))
            with st.expander("View report limitations"):
                for limitation in report_data.get("limitations", []):
                    st.write(f"- {limitation}")

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "ReconScope | Open-source OSINT & Security Reconnaissance"
)
