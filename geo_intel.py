import os

import geoip2.database
import geoip2.errors

CITY_DATABASE_PATH = os.path.join("data", "GeoLite2-City.mmdb")
ASN_DATABASE_PATH = os.path.join("data", "GeoLite2-ASN.mmdb")
TOR_EXIT_NODE_LIST_PATH = os.path.join("data", "tor_exits.txt")

HOSTING_PROVIDER_KEYWORDS = [
    "amazon",
    "aws",
    "microsoft",
    "azure",
    "google",
    "digitalocean",
    "ovh",
    "hetzner",
    "linode",
    "contabo",
    "akamai",
    "cloudflare",
    "fastly",
    "cloudfront",
    "godaddy",
    "namecheap",
    "vultr",
    "scaleway",
]


def database_not_available_result():
    return {
        "country": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "asn_number": None,
        "asn_organisation": None,
        "error": "GeoLite2 database not available. Download GeoLite2-City.mmdb "
        "and GeoLite2-ASN.mmdb from MaxMind and place them in the data/ folder.",
    }


def lookup(ip_string):
    if not os.path.exists(CITY_DATABASE_PATH) or not os.path.exists(ASN_DATABASE_PATH):
        return database_not_available_result()

    city_reader = geoip2.database.Reader(CITY_DATABASE_PATH)
    asn_reader = geoip2.database.Reader(ASN_DATABASE_PATH)

    try:
        city_response = city_reader.city(ip_string)
        asn_response = asn_reader.asn(ip_string)
    except geoip2.errors.AddressNotFoundError:
        city_reader.close()
        asn_reader.close()
        return {
            "country": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "asn_number": None,
            "asn_organisation": None,
            "error": "IP address " + ip_string + " was not found in the GeoLite2 database.",
        }

    result = {
        "country": city_response.country.name,
        "city": city_response.city.name,
        "latitude": city_response.location.latitude,
        "longitude": city_response.location.longitude,
        "asn_number": asn_response.autonomous_system_number,
        "asn_organisation": asn_response.autonomous_system_organization,
        "error": None,
    }

    city_reader.close()
    asn_reader.close()
    return result


def classify_infrastructure(asn_organisation):
    if asn_organisation is None or asn_organisation == "":
        return "unknown"

    lowered_organisation = asn_organisation.lower()

    for keyword in HOSTING_PROVIDER_KEYWORDS:
        if keyword in lowered_organisation:
            return "datacenter"

    return "unknown"


def load_tor_exit_nodes():
    if not os.path.exists(TOR_EXIT_NODE_LIST_PATH):
        return None

    exit_nodes = set()
    file_handle = open(TOR_EXIT_NODE_LIST_PATH, "r")
    for line in file_handle:
        cleaned_line = line.strip()
        if cleaned_line != "":
            exit_nodes.add(cleaned_line)
    file_handle.close()

    return exit_nodes


TOR_EXIT_NODES = load_tor_exit_nodes()


def is_tor_exit(ip_string):
    if TOR_EXIT_NODES is None:
        return "unknown"

    if ip_string in TOR_EXIT_NODES:
        return "yes"

    return "no"


def attribution_confidence(infrastructure_type, tor_status):
    infrastructure_explanation = "This is infrastructure location, not actor location."

    if tor_status == "yes":
        return 0.05, infrastructure_explanation

    if infrastructure_type == "datacenter":
        return 0.1, infrastructure_explanation

    if tor_status == "unknown":
        explanation = (
            "TOR exit node status could not be verified because the local "
            "TOR exit list is missing. This is infrastructure location, "
            "not actor location, and this result should be treated as "
            "unverified rather than clean."
        )
        return 0.2, explanation

    if infrastructure_type == "residential":
        explanation = (
            "This IP appears to belong to a residential or business ISP "
            "connection. This is still infrastructure location, not a "
            "confirmed identity of the sender."
        )
        return 0.6, explanation

    explanation = (
        "The infrastructure type could not be determined, so location "
        "confidence is low."
    )
    return 0.3, explanation


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python geo_intel.py <ip_address>")
    else:
        target_ip = sys.argv[1]

        geo_result = lookup(target_ip)
        infrastructure_type = classify_infrastructure(geo_result["asn_organisation"])
        tor_status = is_tor_exit(target_ip)
        confidence, explanation = attribution_confidence(infrastructure_type, tor_status)

        print("=" * 62)
        print("GEOLOCATION AND ATTRIBUTION")
        print("=" * 62)
        print("IP address        :", target_ip)
        if geo_result["error"] is not None:
            print("Error              :", geo_result["error"])
        else:
            print("Country            :", geo_result["country"])
            print("City               :", geo_result["city"])
            print("Latitude           :", geo_result["latitude"])
            print("Longitude          :", geo_result["longitude"])
            print("ASN number         :", geo_result["asn_number"])
            print("ASN organisation   :", geo_result["asn_organisation"])
        print("Infrastructure type:", infrastructure_type)
        print("TOR exit node      :", tor_status)
        print("Attribution score  :", confidence)
        print("Explanation        :", explanation)
        print("=" * 62)
