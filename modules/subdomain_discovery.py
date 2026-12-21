import time
import uuid
import dns.resolver
import dns.exception

SUBDOMAIN_GROUPS = {
    "Web": [
        "www", "web", "website", "home", "site",
        "www2", "www3", "homepage", "public", "main"
    ],
    "Email": [
        "mail", "email", "smtp", "imap", "pop",
        "webmail", "owa", "outlook", "exchange", "autodiscover"
    ],
    "Remote Access & VPN": [
        "vpn", "sslvpn", "remote", "access", "gateway",
        "globalprotect", "forticlient", "anyconnect",
        "pulse", "securevpn"
    ],
    "Citrix & Remote Desktop": [
        "citrix", "storefront", "workspace", "netscaler",
        "receiver", "rdweb", "rdp", "terminal",
        "horizon", "view"
    ],
    "Identity & Administration": [
        "login", "auth", "sso", "signin", "identity",
        "idp", "admin", "administrator", "management", "manage"
    ],
    "Development & Testing": [
        "dev", "development", "test", "testing", "staging",
        "stage", "uat", "qa", "sandbox", "beta"
    ],
    "Applications & APIs": [
        "api", "app", "apps", "portal", "dashboard",
        "service", "services", "mobile", "connect", "client"
    ],
    "Cloud & Infrastructure": [
        "cloud", "cdn", "assets", "static", "files",
        "storage", "backup", "monitor", "monitoring", "status"
    ],
    "Security & Operations": [
        "security", "soc", "siem", "edr", "mdm",
        "firewall", "proxy", "waf", "logs", "syslog"
    ],
    "Collaboration & File Services": [
        "sharepoint", "teams", "intranet", "ftp", "sftp",
        "transfer", "docs", "document", "wiki", "collab"
    ]
}

# Additional curated passive DNS labels (100 new unique candidates).
for _category, _prefixes in {
    'Web': [
        'www4', 'mobi', 'm', 'blog', 'shop',
        'store', 'support', 'help', 'landing', 'news',
    ],
    'Email': [
        'mx', 'mx1', 'mx2', 'mail1', 'mail2',
        'smtp1', 'smtp2', 'pop3', 'relay', 'autoconfig',
    ],
    'Remote Access & VPN': [
        'vpn1', 'vpn2', 'remote1', 'remote2', 'vpnportal',
        'workplace', 'workfromhome', 'secureaccess', 'clientvpn', 'connectvpn',
    ],
    'Citrix & Remote Desktop': [
        'citrix1', 'citrix2', 'vdi', 'virtualdesktop', 'desktop',
        'remoteapp', 'rdgateway', 'rds', 'terminalserver', 'viewportal',
    ],
    'Identity & Administration': [
        'accounts', 'account', 'sso1', 'saml', 'oauth',
        'adfs', 'ldap', 'directory', 'iam', 'id',
    ],
    'Development & Testing': [
        'git', 'gitlab', 'github', 'jenkins', 'ci',
        'cd', 'build', 'deploy', 'artifacts', 'registry',
    ],
    'Applications & APIs': [
        'customer', 'customers', 'partners', 'partner', 'billing',
        'payments', 'checkout', 'helpdesk', 'tickets', 'supportportal',
    ],
    'Cloud & Infrastructure': [
        'origin', 'edge', 'img', 'images', 'media',
        'download', 'downloads', 'backup1', 'backups', 'object',
    ],
    'Security & Operations': [
        'scanner', 'scan', 'vuln', 'vulnerability', 'splunk',
        'elastic', 'kibana', 'grafana', 'prometheus', 'sentry',
    ],
    'Collaboration & File Services': [
        'calendar', 'meetings', 'zoom', 'meet', 'conference',
        'fileshare', 'drive', 'onedrive', 'box', 'dropbox',
    ],
}.items():
    SUBDOMAIN_GROUPS[_category].extend(_prefixes)

RECORD_TYPES = ["A", "AAAA", "CNAME"]


def get_hostname_inventory():
    inventory = []

    for category, prefixes in SUBDOMAIN_GROUPS.items():
        for prefix in prefixes:
            inventory.append({
                "prefix": prefix,
                "category": category
            })

    return inventory


def query_records(resolver, hostname):
    """Retrieve DNS answers without raising ordinary lookup errors."""

    records = {}

    for record_type in RECORD_TYPES:
        try:
            answer = resolver.resolve(
                hostname,
                record_type,
                raise_on_no_answer=False
            )

            if answer.rrset is not None:
                records[record_type] = sorted(
                    record.to_text() for record in answer
                )

        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer
        ):
            continue

        except dns.exception.DNSException:
            continue

    return records


def detect_wildcard(domain, resolver=None):
    """
    Compare three random hostnames.

    A record type is considered wildcard-suspected
    when at least two random probes return identical
    non-empty answers for that type.
    """

    if resolver is None:
        resolver = dns.resolver.Resolver()

    resolver.timeout = 2
    resolver.lifetime = 4

    probes = []

    for _ in range(3):
        random_label = f"recon-{uuid.uuid4().hex[:12]}"
        hostname = f"{random_label}.{domain}"

        probes.append(query_records(resolver, hostname))
        time.sleep(0.1)

    wildcard_records = {}

    for record_type in RECORD_TYPES:
        signatures = [
            tuple(probe[record_type])
            for probe in probes
            if record_type in probe
        ]

        for signature in set(signatures):
            if signatures.count(signature) >= 2:
                wildcard_records[record_type] = list(signature)
                break

    return {
        "detected": bool(wildcard_records),
        "records": wildcard_records
    }


def discover_subdomains(domain: str) -> list:
    """
    Discover common hostnames and flag possible
    wildcard DNS matches.
    """

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 4

    wildcard = detect_wildcard(domain, resolver)
    wildcard_records = wildcard["records"]

    results = []

    for item in get_hostname_inventory():

        hostname = f"{item['prefix']}.{domain}"
        records = query_records(resolver, hostname)

        matching_types = [
            record_type
            for record_type, values in records.items()
            if record_type in wildcard_records
            and sorted(values) == sorted(wildcard_records[record_type])
        ]

        if matching_types:
            status = "Wildcard match"
        elif records:
            status = "Found"
        else:
            status = "Not found"

        results.append({
            "hostname": hostname,
            "category": item["category"],
            "status": status,
            "wildcard_match": bool(matching_types),
            "records": [
                {
                    "type": record_type,
                    "value": "; ".join(values)
                }
                for record_type, values in records.items()
            ]
        })

        time.sleep(0.1)

    return results

def resolve_certificate_hostnames(hostnames):
    """
    Attempt public DNS resolution for hostnames discovered through
    Certificate Transparency.

    Checks A, AAAA and CNAME records only.
    Does not connect to discovered services.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 4

    results = []

    for hostname in sorted(set(hostnames)):
        hostname = hostname.strip().lower().rstrip(".")

        finding = {
            "hostname": hostname,
            "status": "Does not resolve",
            "records": {},
            "errors": [],
        }

        for record_type in ["A", "AAAA", "CNAME"]:
            try:
                answer = resolver.resolve(
                    hostname,
                    record_type,
                    raise_on_no_answer=False,
                )

                if answer.rrset is not None:
                    finding["records"][record_type] = sorted(
                        record.to_text() for record in answer
                    )

            except dns.resolver.NXDOMAIN:
                finding["status"] = "Does not resolve"
                break

            except dns.resolver.NoAnswer:
                continue

            except (
                dns.exception.Timeout,
                dns.resolver.NoNameservers,
            ) as error:
                finding["errors"].append(
                    f"{record_type}: {type(error).__name__}"
                )

            except dns.exception.DNSException as error:
                finding["errors"].append(
                    f"{record_type}: {type(error).__name__}"
                )

        if finding["records"]:
            finding["status"] = "Resolves"
        elif finding["errors"]:
            finding["status"] = "DNS error"

        results.append(finding)

    return results
