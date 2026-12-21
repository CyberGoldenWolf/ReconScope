
import dns.resolver
import dns.exception

# Indicators are matched against complete TXT record values.
# Matches suggest a DNS relationship, not confirmed product usage.

INDICATORS = [
    {
        "name": "Cisco Duo",
        "category": "Identity & MFA",
        "purpose": "identity verification or multi-factor authentication",
        "keywords": ["duo_sso"],
    },
    {
        "name": "Anthropic",
        "category": "AI Services",
        "purpose": "Anthropic-related services",
        "keywords": ["anthropic"],
    },
    {
        "name": "Microsoft",
        "category": "Cloud & Identity",
        "purpose": "Microsoft domain verification or related services",
        "keywords": ["ms="],
    },
    {
        "name": "KnowBe4",
        "category": "Security Awareness",
        "purpose": "security awareness training or phishing simulations",
        "keywords": [
            "knowbe4",
            "phishspf.knowbe4.com",
            "spf.psm.knowbe4.com",
        ],
    },
    {
        "name": "Proofpoint",
        "category": "Email Security",
        "purpose": "email security or filtering",
        "keywords": [
            "proofpoint",
            "pphosted",
            "ppe-hosted",
        ],
    },
    {
        "name": "Mimecast",
        "category": "Email Security",
        "purpose": "email security or filtering",
        "keywords": [
            "mimecast",
            "mimecastprotect",
        ],
    },
    {
        "name": "Okta",
        "category": "Identity & Access Management",
        "purpose": "identity management or single sign-on",
        "keywords": [
            "okta-domain-verification",
            "okta",
        ],
    },
    {
        "name": "RSA",
        "category": "Identity & MFA",
        "purpose": "RSA identity or authentication services",
        "keywords": [
            "rsa-securid",
            "rsa.com",
            "rsasecurity",
        ],
    },
    {
        "name": "Google",
        "category": "Cloud & Productivity",
        "purpose": "Google services or domain verification",
        "keywords": [
            "google-site-verification",
            "_spf.google.com",
            "googlemail.com",
        ],
    },
    {
        "name": "Atlassian",
        "category": "Business Applications",
        "purpose": "Atlassian services such as Jira or Confluence",
        "keywords": [
            "atlassian-domain-verification",
            "atlassian.net",
        ],
    },
    {
        "name": "Apple",
        "category": "Cloud & Productivity",
        "purpose": "Apple business or domain-associated services",
        "keywords": ["apple-domain-verification"],
    },
    {
        "name": "Dropbox",
        "category": "Cloud & File Services",
        "purpose": "Dropbox business or domain-associated services",
        "keywords": ["dropbox-domain-verification"],
    },
    {
        "name": "Adobe",
        "category": "Business Applications",
        "purpose": "Adobe business or domain-associated services",
        "keywords": ["adobe-idp-site-verification"],
    },
    {
        "name": "Slack",
        "category": "Collaboration",
        "purpose": "Slack collaboration services",
        "keywords": [
            "slack-domain-verification",
            "slack.com",
        ],
    },
]


def get_txt_records(domain):
    """Retrieve every TXT record published at the queried domain name."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    try:
        answer = resolver.resolve(
            domain,
            "TXT",
            raise_on_no_answer=False,
        )

        if answer.rrset is None:
            return []

        return [
            b"".join(record.strings).decode(
                "utf-8",
                errors="replace",
            )
            for record in answer
        ]

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return []


def identify_indicators(record):
    """Return all indicator matches found in a TXT record."""
    matches = []
    normalized_record = record.lower()

    for indicator in INDICATORS:
        matched_keywords = [
            keyword
            for keyword in indicator["keywords"]
            if keyword.lower() in normalized_record
        ]

        if matched_keywords:
            matches.append({
                "name": indicator["name"],
                "category": indicator["category"],
                "purpose": indicator["purpose"],
                "matched_keywords": matched_keywords,
            })

    return matches


def analyze_txt(domain):
    """Retrieve all TXT records and annotate recognized indicators."""
    records = get_txt_records(domain)

    results = []

    for record in records:
        matches = identify_indicators(record)

        results.append({
            # The owner/name is the DNS name queried for this TXT RRset.
            # This module currently queries the root domain only.
            "name": domain,
            "record_name": domain,
            "record": record,
            "matched": bool(matches),
            "indicators": matches,
        })

    return {
        "domain": domain,
        "txt_records": results,
        "record_count": len(results),
        "matched_count": sum(
            1 for item in results if item["matched"]
        ),
    }
