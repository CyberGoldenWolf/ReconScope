# ReconScope assessment methodology

## Purpose

ReconScope combines passive collection of publicly available intelligence with limited, non-intrusive active DNS enumeration. Its results support defensive review and triage; they are not proof of vulnerability, exploitability, ownership, or security compliance.

## 1. Target validation and authorization

The application accepts a fully qualified domain name rather than a URL. The user must confirm that they own the domain or have permission to assess it. The confirmation is an operator attestation; the application does not independently verify authorization.

## 2. DNS intelligence

The DNS module requests common record types for the target domain, including A, AAAA, MX, NS, TXT, and CAA. These are direct DNS queries initiated by ReconScope. They are non-intrusive lookups, but they are active queries rather than passive collection. Returned records are organized for review and used as inputs to later inventory and enrichment stages. DNS results can change over time and may be affected by caching, provider availability, split-horizon DNS, and CDN/shared infrastructure.

## 3. TXT and technology indicators

Published TXT values are reviewed for configured strings and patterns associated with common technology, identity, security, collaboration, and email services. These matches are heuristic. A TXT match may be an ownership-verification token, a legacy record, or an incomplete indicator; it does not confirm that a product is currently deployed or correctly configured.

## 4. Email authentication

- **SPF:** checks for published SPF records and reports selected policy and lookup observations. Complex DNS indirection and provider-specific behavior can limit interpretation.
- **DMARC:** checks the `_dmarc` record and interprets the published policy and selected tags.
- **DKIM:** checks a configured set of common selector names for public DKIM records. Organizations may use custom selectors, so a no-match result is not proof that DKIM is absent.

These checks inspect published DNS configuration; they do not send email or test message delivery.

## 5. Certificate Transparency

The CT module queries crt.sh for exact-domain and wildcard-domain matches. If the primary lookup fails or returns no usable records, it can query the SSLMate Cert Spotter search API. Results are normalized, filtered to the requested domain scope, deduplicated, and labelled with their source. Certificate names are extracted and used as candidate hostnames for DNS resolution.

The exact and wildcard crt.sh queries are handled independently. Retry attempts are bounded; the automated assessment allows at most three total attempts per CT query. Cert Spotter fallback pagination is capped at five pages / 500 issuance records per assessment. Provider coverage, retention, rate limits, and availability differ, so CT results are not a complete inventory of current assets.

## 6. Active DNS enumeration

ReconScope checks a curated list of 200 common hostname prefixes through DNS and resolves hostnames discovered from Certificate Transparency results. These lookups are active DNS enumeration because ReconScope sends queries to determine whether candidate names resolve. The activity is limited to DNS resolution: it does not connect to discovered application services, attempt authentication, scan ports, or exploit systems. Wildcard DNS behavior is assessed heuristically so wildcard-associated results are not treated as individually confirmed assets in reports. The curated list is not exhaustive; undiscovered names may still exist.

## 7. Domain registration intelligence

The registration module obtains available RDAP/WHOIS information and related registrar data, including registration events, nameservers, DNSSEC-related fields, and contact entities when published. Data availability and field semantics vary by registry and registrar. Privacy/proxy services may replace registrant details, and some sources omit fields entirely. ReconScope does not infer missing information.

## 8. Shodan InternetDB enrichment

ReconScope extracts eligible globally routable IPv4 addresses from the collected DNS and hostname inventory and requests their existing Shodan InternetDB summaries. The implementation limits a run to 25 IP lookups. It does not initiate port scans or connect to the discovered services. InternetDB observations may be historical; shared IPs may host unrelated tenants. Ports, tags, and CVE identifiers require independent validation and do not establish exploitability.

Shodan InternetDB is offered for non-commercial use. Review the provider's current terms before any commercial use.

## 9. Asset inventory and report generation

The inventory consolidates DNS, hostname, registration, technology, email-security, CT, and Shodan observations. Each module has a status. If a provider or module fails, the remaining stages can continue and the report can be marked partial. HTML and JSON reports include assessment metadata, findings, module status, operational notes, and limitations.

## Reconnaissance classification

**Passive public-source intelligence** includes Certificate Transparency log retrieval, RDAP/WHOIS registration lookups, and Shodan InternetDB retrieval of previously indexed observations. **Active DNS activity** includes DNS record requests for the target domain, the 200 common-hostname candidate checks, and DNS resolution of CT-derived hostnames. These are limited DNS queries and should not be described as entirely passive reconnaissance.

## Interpretation principles

- A discovered hostname is a candidate asset, not proof of a live service.
- A public IP may be shared by multiple unrelated services or customers.
- A technology indicator is not confirmation of active deployment.
- Absence of a returned record is not proof that the configuration or asset does not exist.
- A CVE reference in third-party data is not proof that the target is vulnerable or exploitable.
- Validate important findings with the asset owner and authoritative provider before taking action.

## Scope exclusions

ReconScope does not perform exploitation, authentication attempts, password testing, credential collection, direct port scanning, vulnerability exploitation, or intrusive service interaction. It is not a replacement for an authorized penetration test, configuration audit, or vulnerability management platform.
