import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone

import psycopg2
from dotenv import load_dotenv

RDAP_URL_TEMPLATE = "https://rdap.org/domain/{domain}"

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS domain_intel_cache (
    id SERIAL PRIMARY KEY,
    domain TEXT UNIQUE NOT NULL,
    registration_date TIMESTAMPTZ,
    registrar TEXT,
    nameservers TEXT[],
    looked_up_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


def get_connection():
    load_dotenv()
    database_url = os.environ.get("DATABASE_URL")
    if database_url is None:
        raise RuntimeError("DATABASE_URL environment variable is not set")
    connection = psycopg2.connect(database_url)
    return connection


def ensure_table_exists(connection):
    cursor = connection.cursor()
    cursor.execute(CREATE_TABLE_SQL)
    connection.commit()
    cursor.close()


def get_cached_lookup(connection, domain):
    cursor = connection.cursor()
    cursor.execute(
        "SELECT registration_date, registrar, nameservers "
        "FROM domain_intel_cache WHERE domain = %s",
        (domain,),
    )
    row = cursor.fetchone()
    cursor.close()

    if row is None:
        return None

    registration_date, registrar, nameservers = row

    registration_date_text = None
    if registration_date is not None:
        registration_date_text = registration_date.isoformat()

    result = {
        "domain": domain,
        "registration_date": registration_date_text,
        "registrar": registrar,
        "nameservers": nameservers,
        "error": None,
        "source": "cache",
    }
    return result


def store_lookup(connection, domain, parsed_result):
    cursor = connection.cursor()
    cursor.execute(
        "INSERT INTO domain_intel_cache (domain, registration_date, registrar, nameservers) "
        "VALUES (%s, %s, %s, %s) ON CONFLICT (domain) DO NOTHING",
        (
            domain,
            parsed_result["registration_date"],
            parsed_result["registrar"],
            parsed_result["nameservers"],
        ),
    )
    connection.commit()
    cursor.close()


def parse_rdap_response(raw_json):
    registration_date = None
    for event in raw_json.get("events", []):
        if event.get("eventAction") == "registration":
            registration_date = event.get("eventDate")

    registrar_name = None
    for entity in raw_json.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue

        vcard_array = entity.get("vcardArray")
        if vcard_array is not None and len(vcard_array) > 1:
            for vcard_field in vcard_array[1]:
                if vcard_field[0] == "fn":
                    registrar_name = vcard_field[3]

        if registrar_name is None:
            registrar_name = entity.get("handle")

    nameservers = []
    for nameserver_entry in raw_json.get("nameservers", []):
        ldh_name = nameserver_entry.get("ldhName")
        if ldh_name is not None:
            nameservers.append(ldh_name.lower())

    return {
        "registration_date": registration_date,
        "registrar": registrar_name,
        "nameservers": nameservers,
    }


def fetch_from_rdap(domain):
    url = RDAP_URL_TEMPLATE.format(domain=domain)
    request = urllib.request.Request(url, headers={"Accept": "application/rdap+json"})

    try:
        response = urllib.request.urlopen(request, timeout=10)
        raw_bytes = response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            error_message = "Domain not found in RDAP registry"
        else:
            error_message = "RDAP lookup failed with HTTP " + str(error.code)
        return {
            "registration_date": None,
            "registrar": None,
            "nameservers": [],
            "error": error_message,
        }
    except urllib.error.URLError:
        return {
            "registration_date": None,
            "registrar": None,
            "nameservers": [],
            "error": "RDAP lookup failed: could not reach rdap.org",
        }

    raw_json = json.loads(raw_bytes)
    parsed_result = parse_rdap_response(raw_json)
    parsed_result["error"] = None
    return parsed_result


def domain_age_in_days(registration_date_text):
    if registration_date_text is None:
        return None

    try:
        registration_datetime = datetime.fromisoformat(
            registration_date_text.replace("Z", "+00:00")
        )
    except ValueError:
        return None

    now = datetime.now(timezone.utc)
    age = now - registration_datetime
    return age.days


def lookup_domain(domain):
    normalised_domain = domain.lower().strip()

    connection = get_connection()
    ensure_table_exists(connection)

    cached_result = get_cached_lookup(connection, normalised_domain)
    if cached_result is not None:
        connection.close()
        return cached_result

    fresh_result = fetch_from_rdap(normalised_domain)
    fresh_result["domain"] = normalised_domain
    fresh_result["source"] = "rdap"

    if fresh_result["error"] is None:
        store_lookup(connection, normalised_domain, fresh_result)

    connection.close()
    return fresh_result


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python domain_intel.py <domain>")
    else:
        target_domain = sys.argv[1]
        lookup_result = lookup_domain(target_domain)
        age_in_days = domain_age_in_days(lookup_result["registration_date"])

        print("=" * 62)
        print("DOMAIN INTELLIGENCE (RDAP)")
        print("=" * 62)
        print("Domain             :", lookup_result["domain"])
        print("Source             :", lookup_result["source"])
        if lookup_result["error"] is not None:
            print("Error              :", lookup_result["error"])
        else:
            print("Registration date  :", lookup_result["registration_date"])
            print("Domain age (days)  :", age_in_days)
            print("Registrar          :", lookup_result["registrar"])
            print("Nameservers        :", lookup_result["nameservers"])
        print("=" * 62)
