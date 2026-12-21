"""Passive domain registration intelligence using RDAP and DNSSEC DS lookups."""
from datetime import datetime, timezone
import ipaddress
import socket
from urllib.parse import urljoin, urlparse
import requests
import dns.resolver
import dns.exception

try:
    import whois as whois_client
except ImportError:  # Optional fallback; RDAP remains the primary source.
    whois_client = None

RDAP_BASE_URL = "https://rdap.org/domain/"
REQUEST_TIMEOUT = 12

MAX_HTTP_REDIRECTS = 4

def _validate_public_https_url(url):
    """Reject non-HTTPS URLs and hosts resolving to non-public IP space."""
    parsed = urlparse(str(url))
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Only HTTPS URLs with a hostname are permitted")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not permitted")
    if parsed.port not in (None, 443):
        raise ValueError("Only the standard HTTPS port is permitted")

    host = parsed.hostname.rstrip(".").lower()
    try:
        literal_ip = ipaddress.ip_address(host)
        addresses = [literal_ip]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as error:
            raise ValueError(f"Unable to resolve RDAP host: {error}") from error
        addresses = []
        for answer in answers:
            try:
                addresses.append(ipaddress.ip_address(answer[4][0].split("%", 1)[0]))
            except ValueError as error:
                raise ValueError("RDAP hostname returned an invalid IP address") from error

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("RDAP host resolves to a non-public or reserved IP address")
    return parsed

def _safe_rdap_get(url, *, timeout=REQUEST_TIMEOUT, headers=None):
    """GET an RDAP resource while validating every redirect destination.

    Automatic redirects are disabled so each Location is checked before it
    is requested. Every hostname must resolve exclusively to globally
    routable addresses.
    """
    current_url = str(url)
    request_headers = headers or {
        "Accept": "application/rdap+json",
        "User-Agent": "ReconScope/1.0",
    }
    for redirect_count in range(MAX_HTTP_REDIRECTS + 1):
        _validate_public_https_url(current_url)
        response = requests.get(
            current_url, timeout=timeout, headers=request_headers,
            allow_redirects=False,
        )
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location")
            if not location:
                raise ValueError("RDAP redirect did not include a Location header")
            if redirect_count >= MAX_HTTP_REDIRECTS:
                raise ValueError("RDAP redirect limit exceeded")
            current_url = urljoin(current_url, location)
            continue
        response.raise_for_status()
        return response
    raise ValueError("RDAP redirect limit exceeded")



def _vcard_properties(entity):
    """Return all RDAP vCard properties without discarding repeated values."""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return []
    return [
        item for item in vcard[1]
        if isinstance(item, list) and len(item) >= 4
    ]


def _property_values(properties, name):
    return [
        item[3] for item in properties
        if str(item[0]).lower() == name.lower()
    ]


def _clean_value(value):
    if isinstance(value, list):
        return ", ".join(
            text for text in (_clean_value(item) for item in value) if text
        )
    if value is None:
        return ""
    return str(value).strip()


def _format_address(value):
    """Format the seven structured vCard ADR components in readable order."""
    if isinstance(value, str):
        return value.strip()
    if not isinstance(value, list):
        return ""
    parts = []
    for component in value:
        text = _clean_value(component)
        if text:
            parts.append(text)
    return ", ".join(parts)


def _contact_from_entity(entity):
    properties = _vcard_properties(entity)
    def first(name):
        values = _property_values(properties, name)
        return next((_clean_value(value) for value in values if _clean_value(value)), "")

    name = first("fn") or _clean_value(entity.get("name"))
    if not name:
        name = first("n")
    organization = first("org")
    emails = list(dict.fromkeys(
        _clean_value(value) for value in _property_values(properties, "email")
        if _clean_value(value)
    ))
    addresses = list(dict.fromkeys(
        _format_address(value) for value in _property_values(properties, "adr")
        if _format_address(value)
    ))

    phones = []
    for item in properties:
        if str(item[0]).lower() != "tel":
            continue
        number = _clean_value(item[3])
        if number.lower().startswith("tel:"):
            number = number[4:]
        if not number:
            continue
        params = item[1] if isinstance(item[1], dict) else {}
        phone_type = params.get("type", [])
        if isinstance(phone_type, str):
            phone_type = [phone_type]
        label = "/".join(str(value).lower() for value in phone_type) or "phone"
        phones.append({"type": label, "number": number})

    return {
        "name": name,
        "organization": organization,
        "email": emails[0] if emails else "",
        "emails": emails,
        "mailing_address": addresses[0] if addresses else "",
        "addresses": addresses,
        "phones": phones,
        "phone": next((p["number"] for p in phones if "voice" in p["type"]), ""),
        "fax": next((p["number"] for p in phones if "fax" in p["type"]), ""),
    }


def _entity_roles(entity):
    roles = entity.get("roles", [])
    return [str(role).strip().lower() for role in roles] if isinstance(roles, list) else []


def _walk_entities(entities, parent_roles=None, parent_handles=None):
    """Yield every entity vCard, including nested registrar/contact entities."""
    parent_roles = list(parent_roles or [])
    parent_handles = list(parent_handles or [])
    for entity in entities if isinstance(entities, list) else []:
        if not isinstance(entity, dict):
            continue
        roles = _entity_roles(entity)
        handle = entity.get("handle")
        ancestry = parent_roles + roles
        handles = parent_handles + ([str(handle)] if handle else [])
        yield entity, roles, ancestry, handles
        yield from _walk_entities(entity.get("entities", []), ancestry, handles)


def _has_contact_data(contact):
    return any((
        contact.get("name"), contact.get("organization"), contact.get("emails"),
        contact.get("addresses"), contact.get("phones"),
    ))


def _contact_identity(contact, roles, handles):
    """Stable deduplication key without dropping distinct vCard entries."""
    return (
        tuple(sorted(roles)), tuple(handles), contact.get("name", ""),
        contact.get("organization", ""), tuple(contact.get("emails", [])),
        tuple(contact.get("addresses", [])),
        tuple((p.get("type", ""), p.get("number", "")) for p in contact.get("phones", [])),
    )


def _get_contacts(entities):
    """Classify primary contacts and preserve every other contact vCard.

    Every vCard with useful contact data is retained in all_vcard_contacts.
    The first registrant, technical, registrar, and abuse entries populate
    their configured sections. Additional entries, unknown roles, and
    unlabelled contacts are also copied to the unmatched section.
    """
    contacts = {"registrant": {}, "technical": {}, "registrar": {}, "abuse": {}}
    other_info = []
    all_contacts = []
    seen_other = set()

    for entity, roles, ancestry, handles in _walk_entities(entities):
        # Skip entity objects that do not actually contain a vCard or contact name.
        has_vcard = bool(_vcard_properties(entity))
        contact = _contact_from_entity(entity)
        if not has_vcard and not contact.get("name"):
            continue
        if not _has_contact_data(contact):
            continue

        record = {
            "roles": roles or ["unspecified"],
            "parent_roles": ancestry[:-len(roles)] if roles else ancestry,
            "entity_handle": str(entity.get("handle", "")),
            **contact,
        }
        all_contacts.append(record)

        primary_category = next(
            (role for role in ("registrant", "technical", "registrar", "abuse")
             if role in roles),
            None,
        )
        assigned_primary = False
        if primary_category and not contacts[primary_category]:
            contacts[primary_category] = contact
            assigned_primary = True

        # Any entry not selected as the primary for its role remains visible
        # at the bottom, including additional vCards in recognized categories.
        if not assigned_primary:
            key = _contact_identity(contact, roles, handles)
            if key not in seen_other:
                seen_other.add(key)
                other_info.append(record)

    return contacts, other_info, all_contacts

def _first_value(data, *keys):
    """Return the first useful WHOIS value, normalizing lists and tuples."""
    for key in keys:
        value = data.get(key) if isinstance(data, dict) else None
        if isinstance(value, (list, tuple)):
            value = next((item for item in value if item not in (None, "")), "")
        if value not in (None, ""):
            return str(value).strip()
    return ""


def _whois_contact_fallback(domain, result):
    """Fill RDAP-redacted/missing contact fields from public WHOIS data."""
    if whois_client is None:
        return
    try:
        record = whois_client.whois(domain)
        data = dict(record) if record is not None else {}
        mappings = {
            "registrant_contact": {
                "name": ("registrant_name", "name"),
                "organization": ("registrant_organization", "org"),
                "email": ("registrant_email", "emails", "email"),
                "mailing_address": ("registrant_address", "address"),
            },
            "technical_contact": {
                "name": ("tech_name", "technical_name"),
                "organization": ("tech_organization", "technical_organization"),
                "email": ("tech_email", "technical_email"),
                "mailing_address": ("tech_address", "technical_address"),
            },
        }
        for contact_key, fields in mappings.items():
            contact = result[contact_key]
            for output_key, whois_keys in fields.items():
                if not contact.get(output_key):
                    value = _first_value(data, *whois_keys)
                    if value:
                        contact[output_key] = value
        if not result.get("registrar_name"):
            result["registrar_name"] = _first_value(data, "registrar")
        if not result.get("registration_date"):
            result["registration_date"] = _first_value(data, "creation_date")
        if not result.get("expiration_date"):
            result["expiration_date"] = _first_value(data, "expiration_date")
        if not result.get("updated_on"):
            result["updated_on"] = _first_value(data, "updated_date")
        if not result.get("name_servers"):
            nameservers = data.get("name_servers", [])
            if isinstance(nameservers, str):
                nameservers = [nameservers]
            result["name_servers"] = sorted({str(item).lower().rstrip(".") for item in nameservers if item})
    except Exception as error:
        # A WHOIS fallback failure must not invalidate successfully retrieved RDAP/DNS data.
        result["errors"].append(f"Supplementary WHOIS lookup unavailable: {type(error).__name__}: {error}")



def _rdap_related_urls(data, domain):
    """Find advertised RDAP links that identify this exact domain.

    RDAP responses contain many ordinary web links. Only follow HTTPS links
    explicitly labelled as related/alternate RDAP JSON, whose URL path ends
    in /domain/<exact-target>. The target must not merely occur in the URL
    hostname, query string, or an unrelated path segment.
    """
    from urllib.parse import urlparse, unquote

    urls = []
    expected = str(domain).strip().lower().rstrip(".")
    link_lists = []

    if isinstance(data, dict) and isinstance(data.get("links"), list):
        link_lists.append(data["links"])

    for entity, _roles, _ancestry, _handles in _walk_entities(
        data.get("entities", []) if isinstance(data, dict) else []
    ):
        if isinstance(entity.get("links"), list):
            link_lists.append(entity["links"])

    for links in link_lists:
        for link in links:
            if not isinstance(link, dict):
                continue

            rel = str(link.get("rel", "")).strip().lower()
            if rel not in {"related", "alternate"}:
                continue

            media_type = str(link.get("type", "")).split(";", 1)[0].strip().lower()
            if media_type != "application/rdap+json":
                continue

            href = link.get("href")
            if not isinstance(href, str) or not href.strip():
                continue

            try:
                parsed = urlparse(href.strip())
                if parsed.scheme.lower() != "https" or not parsed.hostname:
                    continue
                if parsed.username or parsed.password:
                    continue

                host = parsed.hostname.lower().rstrip(".")
                # A domain name in the URL host is not evidence of an RDAP
                # endpoint for that domain.
                if host == expected or host.endswith("." + expected):
                    continue

                path_segments = [
                    unquote(segment).strip().lower().rstrip(".")
                    for segment in parsed.path.split("/")
                    if segment
                ]
                if len(path_segments) < 2:
                    continue
                if path_segments[-2:] != ["domain", expected]:
                    continue

                normalized = parsed.geturl()
                if normalized not in urls:
                    urls.append(normalized)
            except (TypeError, ValueError):
                continue

    return urls


def _contact_from_whois(data, prefix):
    """Normalize common python-whois field names into one contact record."""
    aliases = {
        "registrant": {
            "name": ("registrant_name", "registrant", "name"),
            "organization": ("registrant_organization", "registrant_org", "org"),
            "email": ("registrant_email", "registrant_emails", "emails", "email"),
            "phone": ("registrant_phone", "registrant_telephone", "phone"),
            "fax": ("registrant_fax", "fax"),
            "address": ("registrant_address", "registrant_street", "address"),
        },
        "technical": {
            "name": ("tech_name", "technical_name", "technical_contact"),
            "organization": ("tech_organization", "technical_organization", "tech_org"),
            "email": ("tech_email", "technical_email"),
            "phone": ("tech_phone", "technical_phone", "tech_telephone"),
            "fax": ("tech_fax", "technical_fax"),
            "address": ("tech_address", "technical_address", "tech_street"),
        },
    }
    result = {}
    for field, keys in aliases[prefix].items():
        value = None
        for key in keys:
            if key in data and data[key] not in (None, "", [], ()):
                value = data[key]
                break
        if isinstance(value, (list, tuple, set)):
            values = list(dict.fromkeys(str(v).strip() for v in value if str(v).strip()))
            result[field + ("s" if field == "email" else "_values")] = values
            value = values[0] if values else ""
        elif value is not None:
            value = str(value).strip()
        result[field] = value or ""
    return result


def _append_source_contact(result, category, contact, source):
    """Retain a source-specific contact record without overwriting other sources."""
    if not any(value for value in contact.values() if value not in (None, "", [], {})):
        return
    record = {
        "roles": [category],
        "source": source,
        "name": contact.get("name", ""),
        "organization": contact.get("organization", ""),
        "email": contact.get("email", ""),
        "emails": contact.get("emails", [contact.get("email")] if contact.get("email") else []),
        "mailing_address": contact.get("address", ""),
        "addresses": contact.get("address_values", [contact.get("address")] if contact.get("address") else []),
        "phones": [],
    }
    for kind in ("phone", "fax"):
        if contact.get(kind):
            record["phones"].append({"type": kind, "number": contact[kind]})
    result["source_contacts"].append(record)
    result["all_vcard_contacts"].append(record)
    # WHOIS contacts are also kept in the unmatched bucket as source-attributed
    # evidence; no provider result silently overwrites an RDAP contact.
    result["other_info_found_but_not_matched"].append(record)


def _json_safe(value):
    """Convert WHOIS library values into JSON-safe primitives."""
    from datetime import date, datetime
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)

def _collect_whois_supplement(domain, result):
    """Always attempt supplementary WHOIS, retaining every returned contact."""
    if whois_client is None:
        result["source_status"].append({"source": "WHOIS", "status": "Not available", "detail": "python-whois is not installed"})
        return
    try:
        raw = whois_client.whois(domain)
        data = dict(raw) if raw is not None else {}
        if not data:
            result["source_status"].append({"source": "WHOIS", "status": "No data returned"})
            return
        result["source_status"].append({"source": "WHOIS", "status": "Retrieved"})
        for category in ("registrant", "technical"):
            contact = _contact_from_whois(data, category)
            _append_source_contact(result, category, contact, "WHOIS")
            primary_key = f"{category}_contact"
            primary = result.setdefault(primary_key, {})
            for field in ("name", "organization", "email", "phone", "fax", "mailing_address"):
                whois_field = "address" if field == "mailing_address" else field
                if not primary.get(field) and contact.get(whois_field):
                    primary[field] = contact[whois_field]
            if contact.get("emails"):
                primary["emails"] = list(dict.fromkeys((primary.get("emails") or []) + contact["emails"]))
                if not primary.get("email"):
                    primary["email"] = primary["emails"][0]
            if contact.get("address_values"):
                primary["addresses"] = list(dict.fromkeys((primary.get("addresses") or []) + contact["address_values"]))
                if not primary.get("mailing_address"):
                    primary["mailing_address"] = primary["addresses"][0]
        # Preserve raw WHOIS fields for provider-specific fields not understood
        # by the normalized parser. Values are stringified for JSON reporting.
        result["supplementary_source_data"].append({
            "source": "WHOIS",
            "fields": {str(k): _json_safe(v)
                       for k, v in data.items() if v not in (None, "", [], ())},
        })
        if not result.get("registrar_name"):
            result["registrar_name"] = _first_value(data, "registrar")
        if not result.get("registration_date"):
            result["registration_date"] = _first_value(data, "creation_date")
        if not result.get("expiration_date"):
            result["expiration_date"] = _first_value(data, "expiration_date")
        if not result.get("updated_on"):
            result["updated_on"] = _first_value(data, "updated_date")
        if not result.get("name_servers"):
            nameservers = data.get("name_servers", [])
            if isinstance(nameservers, str):
                nameservers = [nameservers]
            result["name_servers"] = sorted({str(item).lower().rstrip(".") for item in nameservers if item})
    except Exception as error:
        result["source_status"].append({"source": "WHOIS", "status": "Lookup failed", "detail": f"{type(error).__name__}: {error}"})
        result["errors"].append(f"Supplementary WHOIS lookup unavailable: {type(error).__name__}: {error}")


def _event_dates(events):
    dates = {"registration_date": "", "expiration_date": "", "updated_on": ""}
    mapping = {
        "registration": "registration_date",
        "expiration": "expiration_date",
        "last changed": "updated_on",
        "last update of rdap database": "updated_on",
    }
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict):
            continue
        key = mapping.get(str(event.get("eventAction", "")).lower())
        if key and not dates[key]:
            dates[key] = event.get("eventDate", "") or ""
    return dates


def _dnssec_status(domain):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    try:
        answer = resolver.resolve(domain, "DS", raise_on_no_answer=False)
        if answer.rrset is None:
            return {"delegation_status": "Unsigned", "ds_records": [], "error": ""}
        return {
            "delegation_status": "Signed",
            "ds_records": [record.to_text() for record in answer],
            "error": "",
        }
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return {"delegation_status": "Unsigned", "ds_records": [], "error": ""}
    except (dns.exception.DNSException, OSError) as error:
        return {"delegation_status": "Indeterminate", "ds_records": [], "error": str(error)}


def analyze_domain_registration(domain):
    """Retrieve public RDAP registration fields and parent-zone DNSSEC delegation."""
    result = {
        "domain": domain,
        "status": "Unavailable",
        "registration_date": "",
        "expiration_date": "",
        "updated_on": "",
        "name_servers": [],
        "registrant_contact": {
            "name": "", "organization": "", "email": "", "emails": [],
            "mailing_address": "", "addresses": [], "phones": [], "phone": "", "fax": ""
        },
        "technical_contact": {
            "name": "", "organization": "", "email": "", "emails": [],
            "mailing_address": "", "addresses": [], "phones": [], "phone": "", "fax": ""
        },
        "other_info_found_but_not_matched": [],
        "all_vcard_contacts": [],
        "source_contacts": [],
        "source_status": [],
        "supplementary_source_data": [],
        "registrar_contact": {},
        "registrar_abuse_contact": {},
        "registrar_name": "",
        "dnssec": {"delegation_status": "Indeterminate", "ds_records": [], "error": ""},
        "source": "RDAP and DNS",
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "errors": [],
    }

    try:
        primary_url = RDAP_BASE_URL + domain
        response = _safe_rdap_get(primary_url)
        response.raise_for_status()
        primary_data = response.json()
        if not isinstance(primary_data, dict):
            raise ValueError("RDAP response was not a JSON object")

        rdap_documents = [("Registry RDAP", primary_data)]
        result["source_status"].append({"source": "Registry RDAP", "status": "Retrieved", "url": primary_url})
        related_urls = _rdap_related_urls(primary_data, domain)
        for url in related_urls:
            if url == primary_url:
                continue
            try:
                extra_response = _safe_rdap_get(url)
                extra_response.raise_for_status()
                extra_data = extra_response.json()
                if isinstance(extra_data, dict):
                    label = f"Related RDAP ({extra_response.url if hasattr(extra_response, 'url') else url})"
                    rdap_documents.append((label, extra_data))
                    result["source_status"].append({"source": label, "status": "Retrieved", "url": url})
            except Exception as error:
                result["source_status"].append({"source": f"Related RDAP: {url}", "status": "Lookup failed", "detail": f"{type(error).__name__}: {error}"})
                result["errors"].append(f"Related RDAP lookup unavailable: {type(error).__name__}: {error}")

        seen_contacts = set()
        for source_name, data in rdap_documents:
            # Prefer first populated registry dates/nameservers, but preserve
            # all contact records and their provider provenance.
            dates = _event_dates(data.get("events", []))
            for key, value in dates.items():
                if value and not result.get(key):
                    result[key] = value
            if not result["name_servers"]:
                result["name_servers"] = sorted({
                    str(item.get("ldhName", "")).lower().rstrip(".")
                    for item in data.get("nameservers", [])
                    if isinstance(item, dict) and item.get("ldhName")
                })
            entities = data.get("entities", [])
            contacts, other_info, all_contacts = _get_contacts(entities)
            for contact in all_contacts:
                contact = dict(contact)
                contact["source"] = source_name
                identity = (source_name, contact.get("entity_handle"), tuple(contact.get("roles", [])),
                            contact.get("name"), tuple(contact.get("emails", [])),
                            tuple(contact.get("addresses", [])))
                if identity in seen_contacts:
                    continue
                seen_contacts.add(identity)
                result["all_vcard_contacts"].append(contact)
                category = next((role for role in contact.get("roles", [])
                                 if role in {"registrant", "technical", "registrar", "abuse"}), None)
                destination = {"registrant": "registrant_contact", "technical": "technical_contact",
                               "registrar": "registrar_contact", "abuse": "registrar_abuse_contact"}.get(category)
                if destination and not _has_contact_data(result[destination]):
                    result[destination] = {k: v for k, v in contact.items()
                                           if k not in {"roles", "parent_roles", "entity_handle", "source"}}
                else:
                    result["other_info_found_but_not_matched"].append(contact)
            # Fallback for older providers that expose registrar name outside vCard.
            if not result.get("registrar_name"):
                for entity, roles, _ancestry, _handles in _walk_entities(entities):
                    if "registrar" in roles:
                        props = _vcard_properties(entity)
                        vals = _property_values(props, "fn")
                        name = next((_clean_value(v) for v in vals if _clean_value(v)), "") or _clean_value(entity.get("name"))
                        if name:
                            result["registrar_name"] = name
                            break
            result["supplementary_source_data"].append({"source": source_name, "links": data.get("links", [])})

        result["status"] = "Retrieved"
    except requests.RequestException as error:
        result["errors"].append(f"RDAP lookup failed: {type(error).__name__}: {error}")
        result["source_status"].append({"source": "Registry RDAP", "status": "Lookup failed", "detail": str(error)})
    except (ValueError, KeyError, TypeError) as error:
        result["errors"].append(f"RDAP response could not be interpreted: {error}")

    # Always attempt WHOIS as an independent supplementary source, not only
    # when RDAP fields are empty. Conflicting values remain source-attributed.
    _collect_whois_supplement(domain, result)

    result["dnssec"] = _dnssec_status(domain)
    if result["dnssec"].get("error"):
        result["errors"].append(f"DNSSEC delegation lookup failed: {result['dnssec']['error']}")
    if result["status"] == "Retrieved" and result["errors"]:
        result["status"] = "Retrieved with warnings"
    return result
