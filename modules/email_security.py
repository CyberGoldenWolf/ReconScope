
import base64
import re

import dns.resolver
import dns.exception


# Common DKIM selectors. This is a discovery list, not an exhaustive list.
DKIM_SELECTORS = [
    "default",
    "selector1",
    "selector2",
    "google",
    "k1",
    "k2",
    "s1",
    "s2",
    "dkim",
    "mail",
    "email",
    "key1",
    "key2",
    "mandrill",
    "everlytickey1",
    "everlytickey2",
    "mimecast",
    "proofpoint",
    "pp",
    "zoho",
    "hs1",
    "hs2",
]


def create_resolver():
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    return resolver


def get_txt_records(hostname):
    """Retrieve TXT records from a DNS hostname."""
    resolver = create_resolver()

    try:
        answer = resolver.resolve(
            hostname,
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


def analyze_spf(domain):
    """Perform basic SPF record and policy analysis."""
    records = [
        record for record in get_txt_records(domain)
        if record.strip().lower().startswith("v=spf1")
    ]

    findings = []

    if not records:
        return {
            "status": "Missing",
            "records": [],
            "lookup_count": 0,
            "findings": [
                {
                    "severity": "Warning",
                    "title": "SPF record not found",
                    "description": (
                        "No SPF record was found at the root domain."
                    ),
                }
            ],
        }

    if len(records) > 1:
        findings.append({
            "severity": "High",
            "title": "Multiple SPF records",
            "description": (
                "More than one SPF record was found. Multiple SPF "
                "records can cause SPF evaluation errors."
            ),
        })

    # Analyze the first record for the remaining checks.
    record = records[0]
    terms = record.split()

    lookup_mechanisms = {
        "include",
        "a",
        "mx",
        "ptr",
        "exists",
    }

    lookup_count = 0
    all_mechanisms = []

    for term in terms[1:]:
        value = term.lower()

        if value.startswith("redirect="):
            lookup_count += 1

        mechanism = re.match(
            r"^[+\-~?]?([a-z]+)",
            value,
        )

        if mechanism:
            mechanism_name = mechanism.group(1)

            if mechanism_name in lookup_mechanisms:
                lookup_count += 1

            if mechanism_name == "all":
                all_mechanisms.append(value)

    if lookup_count > 10:
        findings.append({
            "severity": "High",
            "title": "SPF DNS lookup limit exceeded",
            "description": (
                f"The record contains approximately {lookup_count} "
                "DNS-lookup mechanisms. SPF processing has a limit "
                "of 10 DNS-lookup terms."
            ),
        })
    elif lookup_count >= 8:
        findings.append({
            "severity": "Warning",
            "title": "SPF lookup count is approaching the limit",
            "description": (
                f"Approximately {lookup_count} DNS-lookup mechanisms "
                "were identified. Review the SPF record and any "
                "included policies."
            ),
        })

    if not all_mechanisms:
        findings.append({
            "severity": "Warning",
            "title": "SPF all mechanism missing",
            "description": (
                "No 'all' mechanism was identified. Review the "
                "intended SPF policy."
            ),
        })
    else:
        all_mechanism = all_mechanisms[-1]

        if all_mechanism.startswith("+"):
            findings.append({
                "severity": "High",
                "title": "Permissive SPF policy",
                "description": (
                    "The SPF record uses +all, which authorizes "
                    "all senders. This is generally unsafe."
                ),
            })
        elif all_mechanism.startswith("?"):
            findings.append({
                "severity": "Warning",
                "title": "Neutral SPF policy",
                "description": (
                    "The SPF record uses ?all, which does not "
                    "explicitly authorize or reject other senders."
                ),
            })
        elif all_mechanism.startswith("~"):
            findings.append({
                "severity": "Info",
                "title": "SPF soft-fail policy",
                "description": (
                    "The SPF record uses ~all. Unauthorized senders "
                    "are marked as soft-fail rather than hard-fail."
                ),
            })
        elif all_mechanism.startswith("-"):
            findings.append({
                "severity": "Info",
                "title": "SPF hard-fail policy",
                "description": (
                    "The SPF record uses -all to designate "
                    "unauthorized senders as failures."
                ),
            })

    if len(records) == 1:
        findings.append({
            "severity": "Info",
            "title": "SPF record discovered",
            "description": "A root-domain SPF record was found.",
        })

    return {
        "status": "Found",
        "records": records,
        "lookup_count": lookup_count,
        "findings": findings,
    }


def analyze_dmarc(domain):
    """Retrieve and interpret the domain's DMARC policy."""
    hostname = f"_dmarc.{domain}"

    records = [
        record for record in get_txt_records(hostname)
        if record.strip().lower().startswith("v=dmarc1")
    ]

    findings = []

    if not records:
        return {
            "status": "Missing",
            "record": None,
            "tags": {},
            "findings": [
                {
                    "severity": "Warning",
                    "title": "DMARC record not found",
                    "description": (
                        "No DMARC policy was found at "
                        f"{hostname}."
                    ),
                }
            ],
        }

    if len(records) > 1:
        findings.append({
            "severity": "High",
            "title": "Multiple DMARC records",
            "description": (
                "Multiple DMARC records were found. This can "
                "cause DMARC evaluation errors."
            ),
        })

    record = records[0]
    tags = {}

    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()

    policy = tags.get("p", "").lower()

    if policy == "none":
        findings.append({
            "severity": "Warning",
            "title": "DMARC monitoring policy",
            "description": (
                "The policy is p=none. DMARC reports may be "
                "collected, but the policy does not request "
                "quarantine or rejection of failing messages."
            ),
        })
    elif policy == "quarantine":
        findings.append({
            "severity": "Info",
            "title": "DMARC quarantine policy",
            "description": (
                "The policy requests that messages failing "
                "DMARC be treated as suspicious."
            ),
        })
    elif policy == "reject":
        findings.append({
            "severity": "Info",
            "title": "DMARC reject policy",
            "description": (
                "The policy requests rejection of messages "
                "that fail DMARC."
            ),
        })
    else:
        findings.append({
            "severity": "Warning",
            "title": "DMARC policy value requires review",
            "description": (
                "A DMARC record was found, but its policy "
                "could not be interpreted."
            ),
        })

    if tags.get("rua"):
        findings.append({
            "severity": "Info",
            "title": "Aggregate reporting configured",
            "description": (
                "The DMARC record publishes one or more "
                "aggregate report destinations."
            ),
        })
    else:
        findings.append({
            "severity": "Warning",
            "title": "No aggregate reporting destination",
            "description": (
                "No rua destination was identified in the "
                "DMARC record."
            ),
        })

    return {
        "status": "Found",
        "record": record,
        "tags": tags,
        "findings": findings,
    }


def analyze_dkim(domain):
    """Check common DKIM selectors for published public keys."""
    discovered = []

    for selector in DKIM_SELECTORS:
        hostname = f"{selector}._domainkey.{domain}"
        records = get_txt_records(hostname)

        for record in records:
            if "v=DKIM1" in record.upper() or "p=" in record.lower():
                tags = {}

                for part in record.split(";"):
                    if "=" in part:
                        key, value = part.split("=", 1)
                        tags[key.strip().lower()] = value.strip()

                public_key = tags.get("p", "")
                key_type = tags.get("k", "rsa").lower()

                key_bits = None

                if public_key:
                    try:
                        decoded_key = base64.b64decode(
                            public_key + "=" * (-len(public_key) % 4)
                        )

                        # RSA public keys contain an encoded modulus.
                        # This is a basic estimate, not full key validation.
                        if key_type == "rsa" and len(decoded_key) > 0:
                            key_bits = len(decoded_key) * 8

                    except Exception:
                        key_bits = None

                discovered.append({
                    "selector": selector,
                    "hostname": hostname,
                    "record": record,
                    "key_type": key_type,
                    "key_bits_estimate": key_bits,
                    "key_revoked": not bool(public_key),
                })

    findings = []

    if discovered:
        findings.append({
            "severity": "Info",
            "title": "DKIM selectors discovered",
            "description": (
                f"Found {len(discovered)} matching public DKIM "
                "selector record(s) from the common selector list."
            ),
        })
    else:
        findings.append({
            "severity": "Info",
            "title": "No common DKIM selectors discovered",
            "description": (
                "No matching records were found among the selectors "
                "checked. The organization may use custom selectors; "
                "this does not establish that DKIM is absent."
            ),
        })

    return {
        "status": "Found" if discovered else "Not discovered",
        "selectors_checked": len(DKIM_SELECTORS),
        "discovered": discovered,
        "findings": findings,
    }


def analyze_email_security(domain):
    """Run SPF, DMARC, and DKIM checks."""
    return {
        "domain": domain,
        "spf": analyze_spf(domain),
        "dmarc": analyze_dmarc(domain),
        "dkim": analyze_dkim(domain),
    }
