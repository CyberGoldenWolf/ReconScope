# ReconScope testing and automated assessment

## Run the test suite

From the project root with the virtual environment active:

```powershell
python -m unittest discover -s tests -v
```

The suite uses synthetic domains, reserved example IP addresses, mocked external providers, and local fixtures. It does not need live target lookups.

## One-click assessment

The main dashboard provides **Run All Security Tests and Generate Reports** after the user validates the target and confirms authorization. The runner executes the passive modules in sequence:

1. DNS intelligence
2. Technology / TXT intelligence
3. SPF, DKIM, and DMARC email-security checks
4. Certificate Transparency
5. Active DNS enumeration of common hostname candidates and DNS resolution of CT-derived hostnames
6. RDAP / registrar intelligence
7. Shodan InternetDB enrichment for eligible public IPv4 addresses already collected
8. HTML and JSON report generation

Shodan and registration intelligence run by default. Shodan uses previously indexed InternetDB data and does not initiate scans or connect to discovered services. RDAP follows validated public HTTPS RDAP endpoints and reports unavailable fields rather than inferring them.

### Certificate Transparency retry policy

The exact-domain and wildcard crt.sh queries are handled independently. Each query gets at most **three total attempts** (the initial request plus up to two retries) for retryable network failures, timeouts, HTTP 429, and server errors. A successful query is not repeated when the other query fails. Non-retryable response/validation errors are reported without wasting the remaining attempts.

If crt.sh errors or returns no records, ReconScope automatically falls back to the independent SSLMate Cert Spotter CT Search API. Cert Spotter is queried for the domain and its subdomains, including wildcard matches. Results are normalized into the common certificate format, labelled by source, filtered to the requested domain scope, and deduplicated. Fallback pagination is bounded to five pages / 500 issuance records per assessment. The unauthenticated Cert Spotter API has limited evaluation usage; production or frequent use may require an API key. Cert Spotter's search API returns unexpired issuances, so historical coverage can differ from crt.sh. Provider status and source attribution are included in the assessment/report.

Any certificate records retrieved from either provider are retained. If one provider fails but another returns records, CT is marked **Completed with warnings** rather than failed. The assessment continues regardless.

### Partial results

Each module is isolated. An exception or provider outage is recorded against that module and does not stop later modules. The report status is marked partial when a required assessment module does not complete successfully.

### Report privacy

HTML and JSON reports preserve the registration data supplied by the registration module, including source-returned registrant and contact details when present. Treat reports as potentially containing personal information and review/redact them before sharing. The interactive registration view also displays available source-returned contact information.

## Manual module workflows

The existing individual module sections remain available for targeted checks and troubleshooting. The one-click assessment is an additional workflow and does not remove those controls.
