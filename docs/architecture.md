# ReconScope architecture

## Overview

ReconScope is organized as a Streamlit presentation layer, a small orchestration layer, independent assessment modules, and shared inventory/reporting functions.

```text
Browser
  │
  ▼
app.py (Streamlit UI and session state)
  │
  ├── Manual module workflows ─────────────┐
  │                                       │
  └── core/assessment_runner.py            │
          │                                │
          ├── modules/dns_analysis.py      │
          ├── modules/txt_intelligence.py  │
          ├── modules/email_security.py    │
          ├── modules/certificate_transparency.py
          ├── modules/subdomain_discovery.py
          ├── modules/rdap_intelligence.py│
          └── modules/shodan_intelligence.py
                    │                     │
                    ▼                     ▼
             asset_inventory.py ◄─────────┘
                    │
                    ▼
              reporting.py
                    │
             HTML and JSON
```

## Main components

### `app.py`

Owns the Streamlit interface, target entry and authorization confirmation, navigation, module-specific controls, progress display, and report download controls. The interface retains individual module workflows in addition to the one-click assessment.

### `core/domain_validator.py`

Normalizes and validates the target as a fully qualified ASCII domain name. It rejects URL schemes, paths, malformed labels, and incomplete domain values. This is input validation, not proof of domain ownership or authorization.

### `core/assessment_runner.py`

Coordinates the automated assessment in a defined sequence. It records per-module status, reports progress through a callback, catches module-level exceptions so later steps can continue, builds the consolidated inventory, and prepares report data. Certificate Transparency has a bounded retry policy.

### `modules/`

Each module handles a specific passive information source or analysis task:

- `dns_analysis.py` — public DNS record retrieval.
- `txt_intelligence.py` — TXT record collection and heuristic technology indicators.
- `email_security.py` — SPF, DMARC, and common DKIM-selector checks.
- `certificate_transparency.py` — crt.sh and Cert Spotter CT search, normalization, scope filtering, and hostname extraction.
- `subdomain_discovery.py` — curated common-name DNS checks, wildcard handling, and resolution of CT-derived hostnames.
- `rdap_intelligence.py` — registration, registrar, DNSSEC, and available contact information from RDAP/WHOIS-related sources.
- `shodan_intelligence.py` — passive Shodan InternetDB lookups for eligible public IPv4 addresses.
- `ip_classification.py` — IP classification and provider/proxy annotations used by inventory and reporting.
- `asset_inventory.py` — merges module output into a common assessment inventory and tracks module status.
- `reporting.py` — creates portable HTML and JSON report data and applies report-level filtering/limitations.

### `tests/`

Unit tests cover input validation, module logic, provider handling, report generation, UI workflow expectations, and branding/theme configuration. Network-facing behavior is tested with mocks and fixtures where possible.

## Data flow

1. The user enters a domain and confirms authorization.
2. The application normalizes the domain before using it as the assessment target.
3. Modules retrieve public records or analyze returned values.
4. CT-derived hostnames and curated hostname candidates are checked and resolved through DNS.
5. The inventory combines root-domain and hostname observations, registration metadata, email-security results, and provider status.
6. Shodan InternetDB is queried only for eligible public IPv4 addresses already collected by the assessment.
7. The reporting module generates HTML and JSON representations from the consolidated inventory.

## External services and network boundaries

ReconScope relies on public DNS infrastructure and third-party public information services. Availability, coverage, rate limits, and terms are outside the application's control. The CT module uses crt.sh with Cert Spotter fallback. Registration intelligence uses RDAP/WHOIS-related sources. Shodan enrichment uses the public InternetDB summary endpoint.

The application is intended to retrieve public metadata, not to interact with discovered services. Shodan InternetDB returns previously indexed information; ReconScope does not use it to initiate a scan. RDAP and CT requests include destination validation and bounded request handling. These application-level controls do not replace network egress controls or a controlled execution environment.

## Failure handling

The full assessment records module status and operational errors. A failed external lookup should not prevent unrelated modules from running. Reports can therefore be marked partial. A missing result must not be interpreted as proof that an asset, record, or security control does not exist.

## Reporting and privacy

Report generation preserves the registration data supplied by the registration module, including source-returned contact details where present. Reports may therefore contain personal information. Review, redact, and protect reports before sharing them. Wildcard-associated hostname matches are excluded from the report's individual asset list because they are not reliable individual asset confirmations.
