
import re


def normalize_domain(domain: str) -> str:
    """Validate and normalize an ASCII domain name."""

    if not isinstance(domain, str):
        raise ValueError("Domain must be text.")

    domain = domain.strip().lower().rstrip(".")

    if not domain or len(domain) > 253:
        raise ValueError("Invalid domain length.")

    if "://" in domain or "/" in domain:
        raise ValueError("Enter a domain, not a URL.")

    label_pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    labels = domain.split(".")

    if len(labels) < 2:
        raise ValueError("Enter a fully qualified domain.")

    if not all(label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Invalid domain format.")

    return domain
