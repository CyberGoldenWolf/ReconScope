import dns.resolver
import dns.exception

from modules.ip_classification import is_cloudflare_proxy_ip

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]
CLOUDFLARE_ANNOTATION = "Appears to be Cloudflare Proxy IP"


def analyze_dns(domain: str) -> list:
    """Retrieve selected public DNS records and annotate Cloudflare edge IPs.

    The raw DNS response is retained in ``raw_value``. The user-facing
    ``value`` field adds a cautious annotation to matching A/AAAA addresses.
    """
    results = []

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    for record_type in RECORD_TYPES:
        finding = {
            "domain": domain,
            "record_type": record_type,
            "status": "",
            "value": "",
            "raw_value": "",
            "cloudflare_proxy_ips": [],
        }

        try:
            answer = resolver.resolve(
                domain,
                record_type,
                raise_on_no_answer=False
            )

            if answer.rrset is None:
                finding["status"] = "No record"
            else:
                finding["status"] = "Found"
                raw_values = [record.to_text() for record in answer]
                finding["raw_value"] = "; ".join(raw_values)

                display_values = []
                for raw_value in raw_values:
                    if record_type in ("A", "AAAA") and is_cloudflare_proxy_ip(raw_value):
                        display_values.append(
                            f"{raw_value} ({CLOUDFLARE_ANNOTATION})"
                        )
                        finding["cloudflare_proxy_ips"].append(raw_value)
                    else:
                        display_values.append(raw_value)

                finding["value"] = "; ".join(display_values)

        except dns.resolver.NXDOMAIN:
            finding["status"] = "Domain does not exist"

        except dns.resolver.NoAnswer:
            finding["status"] = "No record"

        except dns.exception.Timeout:
            finding["status"] = "Timeout"

        except dns.resolver.NoNameservers:
            finding["status"] = "DNS server unavailable"

        except Exception as error:
            finding["status"] = "Lookup error"
            finding["value"] = str(error)
            finding["raw_value"] = str(error)

        results.append(finding)

    return results
