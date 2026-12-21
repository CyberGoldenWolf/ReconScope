# ReconScope

**Open-source technology intelligence and domain security assessment.**

ReconScope is a Python and Streamlit application for collecting and organizing publicly available domain information into a repeatable assessment. It brings DNS, email-authentication, Certificate Transparency, subdomain, domain-registration, and Shodan InternetDB observations together in one interface, with HTML and JSON reporting.

> **Use only on domains you own or are explicitly authorized to assess.** ReconScope combines passive public-source intelligence with limited, non-intrusive active DNS enumeration. It does not exploit systems, attempt authentication, perform direct port scans, or connect to discovered application services.

## Highlights

- **DNS intelligence:** retrieves common public DNS record types, including A, AAAA, MX, NS, TXT, and CAA.
- **Active DNS enumeration:** checks a curated list of common hostname candidates and resolves hostnames identified through Certificate Transparency. Wildcard-DNS behaviour is assessed heuristically. These DNS lookups are active queries, not passive collection.
- **Certificate Transparency:** queries crt.sh and can fall back to the SSLMate Cert Spotter search API. Certificate-derived hostnames are normalized and filtered to the target domain scope.
- **Email security:** reviews published SPF and DMARC records and checks a configured list of common DKIM selectors.
- **Technology indicators:** identifies heuristic product/service indicators in public TXT records. A match is an indicator, not proof that a product is actively deployed.
- **Registration intelligence:** gathers available RDAP/WHOIS registration details, registrar information, DNSSEC information, and source-returned contact data.
- **Shodan InternetDB enrichment:** retrieves previously indexed InternetDB observations for eligible public IPv4 addresses found during the assessment. It does not initiate scans or connect to those addresses.
- **Asset inventory and reports:** consolidates findings and exports HTML and JSON reports. Partial module failures are recorded so the remaining workflow can continue.

## Screenshots

The following screenshots show the ReconScope interface and example assessment output. Target identifiers and result values have been obscured for privacy. These are illustrative captures, not a promise that every provider will return the same results for another target or at another time.

### Main dashboard

![ReconScope main dashboard](docs/screenshots/main-dashboard.webp)

### Assessment workflow

![ReconScope assessment workflow](docs/screenshots/assessment-workflow.webp)

### DNS intelligence

![ReconScope DNS intelligence results](docs/screenshots/dns-intelligence.webp)

### Certificate Transparency

![ReconScope Certificate Transparency results](docs/screenshots/certificate-transparency.webp)

### HTML assessment report

![ReconScope HTML assessment report](docs/screenshots/html-report.webp)

## Requirements

- Windows, macOS, or Linux
- Python 3.10 or newer is recommended; the project has been developed and tested in a Python 3.14 environment
- Internet access for public DNS and third-party intelligence lookups
- A modern web browser

The project dependencies are listed in [`requirements.txt`](requirements.txt). Shodan InternetDB basic lookups do not require an API key. The unauthenticated Cert Spotter search API has limited evaluation usage; frequent or production use may require an API key and is subject to provider terms.

## Installation (Windows PowerShell)

1. Download or clone this repository and open PowerShell in the project folder (the folder containing `app.py`).
2. Create a virtual environment:

   ```powershell
   py -m venv .venv
   ```

3. Activate it:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use the Python executable inside `.venv` directly or follow your organization's approved PowerShell policy; do not weaken system policy solely to run this application.

4. Upgrade pip and install dependencies:

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

5. Start ReconScope:

   ```powershell
   python -m streamlit run app.py
   ```

Streamlit prints a local address in the terminal and normally opens the application in your browser. ReconScope's dark theme is configured in `.streamlit/config.toml`.

## Quick start

1. Enter the fully qualified domain name to assess (for example, `example.com`; do not enter a URL or path).
2. Validate the target and confirm that you own the domain or have permission to assess it.
3. For a consolidated assessment, select **Run All Security Tests and Generate Reports**.
4. Review module status, findings, warnings, and limitations. A module may return partial results or fail when an external provider is unavailable.
5. Download the generated HTML and JSON reports.

Individual module workflows remain available for targeted checks. Registrar information can also be retrieved separately from the DNS Analysis section; DNS analysis runs independently.

## Automated assessment workflow

The full assessment runs these stages in sequence:

1. DNS intelligence
2. TXT / technology intelligence
3. SPF, DMARC, and common-selector DKIM checks
4. Certificate Transparency lookup
5. Active DNS enumeration of common hostname candidates and DNS resolution of CT-derived hostnames
6. RDAP / registrar intelligence
7. Shodan InternetDB enrichment for eligible public IPv4 addresses already collected
8. HTML and JSON report generation

Each module is isolated. A provider error is recorded and does not automatically stop later stages. The final report indicates whether the assessment is complete or partial.

## Important interpretation notes

ReconScope is an information-gathering and triage aid, not a vulnerability scanner or certification of security. Consider these limitations when interpreting findings:

- DNS and certificate records do not prove that a hostname currently hosts a live application or that a service is secure.
- TXT-based technology identification is heuristic and can produce false positives or miss products that do not publish recognizable values.
- DKIM discovery checks a configured list of common selectors. Custom selectors may not be found; a no-match result does not prove DKIM is absent.
- Active DNS enumeration checks a curated hostname list and resolves CT-derived names. It is not exhaustive. Wildcard detection is heuristic and can produce false positives or negatives.
- Certificate Transparency provider coverage and availability differ. Cert Spotter search results may have different historical coverage from crt.sh.
- Shodan InternetDB observations are third-party, previously indexed data. Shared hosting and CDN addresses may represent unrelated tenants; a listed port or CVE identifier is not proof of current exposure or exploitability.
- Registration and contact information varies by registry, registrar, privacy service, and RDAP/WHOIS source. Missing fields are not inferred.

## Privacy and data handling

ReconScope queries public information providers using the target domain and, where applicable, discovered public IP addresses. Registration data returned by RDAP/WHOIS can include personal contact details; review and redact reports before sharing them. Do not publish reports containing personal, confidential, or client-identifying information without an appropriate basis and authorization.

Use synthetic reserved domains and mock data in tests, examples, screenshots, and documentation. Never commit client domains, real assessment outputs, API keys, credentials, or other sensitive information. Review `.gitignore` before committing.

## Testing

Run the unit tests from the project root with the virtual environment active:

```powershell
python -m unittest discover -s tests -v
```

The test suite is designed to use synthetic domains, reserved example IP addresses, local fixtures, and mocked external providers rather than requiring live target lookups. See [`TESTING.md`](TESTING.md) for test and workflow details.

## Project layout

```text
ReconScope/
├── app.py
├── core/
│   ├── assessment_runner.py
│   └── domain_validator.py
├── modules/
│   ├── asset_inventory.py
│   ├── certificate_transparency.py
│   ├── dns_analysis.py
│   ├── email_security.py
│   ├── ip_classification.py
│   ├── rdap_intelligence.py
│   ├── reporting.py
│   ├── shodan_intelligence.py
│   ├── subdomain_discovery.py
│   └── txt_intelligence.py
├── assets/
├── tests/
├── .streamlit/
├── requirements.txt
└── TESTING.md
```

## Responsible use and scope

Only assess domains for which you have explicit authorization. Respect the terms, rate limits, and acceptable-use policies of all third-party services. ReconScope does not provide exploitation, credential collection, password testing, stealth, or evasion functionality. Findings should be validated by the domain owner and relevant service providers before operational decisions are made.

## License

No license file is currently included. Unless and until a license is added, do not assume that the repository grants permission to redistribute or create derivative works. The repository owner should select and add an appropriate open-source license before inviting public contributions.

## Contributions and feedback

Bug reports, reproducible test cases using synthetic data, and suggestions for improving assessment accuracy are welcome once the public repository is available. Do not include private target details, credentials, or unredacted assessment reports in public issues.
