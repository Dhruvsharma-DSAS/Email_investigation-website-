import re
from email.utils import parseaddr

import dns.resolver

import domain_intel

URL_PATTERN = re.compile(r'https?://[^\s<>"\')]+')

SUSPICIOUS_TLDS = ["zip", "top", "xyz", "click", "work", "gq", "tk", "ml", "cf", "ga"]
URL_SHORTENER_HOSTS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"]

NO_ORIGIN_LIMITATION = (
    "No Received headers were present, so the origin IP, relay path, and the "
    "authentication results as actually verified by the receiving mail server "
    "could not be determined. The sender's domain was never resolved to an IP "
    "address to fill this gap — that would be the domain's web server, not the "
    "sending machine, and presenting it as origin would be fabricated evidence."
)


def detect_input_type(raw_text):
    has_received = bool(re.search(r"^received:", raw_text, re.IGNORECASE | re.MULTILINE))
    if has_received:
        return "full_headers"

    has_from = bool(re.search(r"^from:", raw_text, re.IGNORECASE | re.MULTILINE))
    has_subject = bool(re.search(r"^subject:", raw_text, re.IGNORECASE | re.MULTILINE))
    has_date = bool(re.search(r"^date:", raw_text, re.IGNORECASE | re.MULTILINE))

    if has_from or has_subject or has_date:
        return "partial"

    return "body_only"


def extract_from_domain(raw_text):
    match = re.search(r"^From:\s*(.+)$", raw_text, re.IGNORECASE | re.MULTILINE)
    if match is None:
        return None

    from_line = match.group(1).strip()
    name, addr = parseaddr(from_line)

    if "@" not in addr:
        return None

    domain = addr.split("@")[-1].strip().lower().rstrip(">")
    if domain == "":
        return None

    return domain


def check_spf_record(domain):
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
    except Exception:
        return False

    for answer in answers:
        txt_value = b"".join(answer.strings).decode("utf-8", errors="ignore")
        if txt_value.lower().startswith("v=spf1"):
            return True

    return False


def check_dmarc_record(domain):
    dmarc_domain = "_dmarc." + domain
    try:
        answers = dns.resolver.resolve(dmarc_domain, "TXT", lifetime=5)
    except Exception:
        return False

    for answer in answers:
        txt_value = b"".join(answer.strings).decode("utf-8", errors="ignore")
        if txt_value.lower().startswith("v=dmarc1"):
            return True

    return False


def check_mx_records(domain):
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=5)
    except Exception:
        return False

    return len(answers) > 0


def build_domain_intelligence(domain):
    try:
        rdap_result = domain_intel.lookup_domain(domain)
    except Exception as error:
        rdap_result = {
            "registration_date": None,
            "registrar": None,
            "nameservers": None,
            "error": "Domain lookup failed: " + str(error),
        }

    domain_age_days = domain_intel.domain_age_in_days(rdap_result.get("registration_date"))

    return {
        "domain": domain,
        "registration_date": rdap_result.get("registration_date"),
        "domain_age_days": domain_age_days,
        "registrar": rdap_result.get("registrar"),
        "nameservers": rdap_result.get("nameservers"),
        "rdap_error": rdap_result.get("error"),
        "spf_found": check_spf_record(domain),
        "dmarc_found": check_dmarc_record(domain),
        "mx_found": check_mx_records(domain),
    }


def analyze_url_lexical_features(url):
    reasons = []

    host_match = re.search(r"https?://([^/\s]+)", url)
    host = host_match.group(1).lower() if host_match else ""

    if "@" in host:
        reasons.append("contains an @ symbol before the host, a common obfuscation trick")
        host = host.split("@")[-1]

    host_without_port = host.split(":")[0]

    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host_without_port):
        reasons.append("host is a raw IP address, not a domain name")

    labels = host_without_port.split(".")
    if len(labels) > 4:
        reasons.append("unusually many subdomains (" + str(len(labels)) + " labels)")

    if host_without_port.startswith("xn--") or ".xn--" in host_without_port:
        reasons.append("uses punycode encoding, sometimes used to spoof lookalike domains")

    tld = labels[-1] if len(labels) > 0 else ""
    if tld in SUSPICIOUS_TLDS:
        reasons.append("uses a TLD commonly abused for phishing (." + tld + ")")

    for shortener_host in URL_SHORTENER_HOSTS:
        if shortener_host in host_without_port:
            reasons.append("uses a URL shortener (" + shortener_host + "), which hides the real destination")

    if len(url) > 100:
        reasons.append("unusually long URL (" + str(len(url)) + " characters)")

    suspicious = len(reasons) > 0

    return {"url": url, "host": host_without_port, "suspicious": suspicious, "reasons": reasons}


def analyze_urls_in_text(text):
    seen = set()
    unique_urls = []
    for raw_url in URL_PATTERN.findall(text):
        cleaned_url = raw_url.rstrip(".,;:!?)")
        if cleaned_url not in seen:
            seen.add(cleaned_url)
            unique_urls.append(cleaned_url)

    return [analyze_url_lexical_features(url) for url in unique_urls]


def analyze_partial(raw_text):
    input_type = detect_input_type(raw_text)
    from_domain = extract_from_domain(raw_text)

    limitations = [NO_ORIGIN_LIMITATION]
    domain_intelligence = None

    if input_type == "partial" and from_domain is not None:
        domain_intelligence = build_domain_intelligence(from_domain)
    elif input_type == "partial" and from_domain is None:
        limitations.append(
            "A From line was present but no valid sender domain could be "
            "extracted from it, so domain intelligence and DNS checks were skipped."
        )
    elif input_type == "body_only":
        limitations.append(
            "No email headers were found at all, so the sender domain, domain "
            "registration age, SPF, DMARC and MX records could not be checked."
        )

    if input_type == "partial":
        completeness = "partial"
    elif input_type == "body_only":
        completeness = "minimal"
    else:
        completeness = "full"

    url_findings = analyze_urls_in_text(raw_text)

    problems = []

    if domain_intelligence is not None:
        if domain_intelligence["domain_age_days"] is not None and domain_intelligence["domain_age_days"] < 90:
            problems.append(
                "Sending domain " + from_domain + " was registered only "
                + str(domain_intelligence["domain_age_days"]) + " days ago"
            )
        if domain_intelligence["spf_found"] is False:
            problems.append("Sending domain " + from_domain + " does not publish an SPF record")
        if domain_intelligence["dmarc_found"] is False:
            problems.append("Sending domain " + from_domain + " does not publish a DMARC record")
        if domain_intelligence["mx_found"] is False:
            problems.append("Sending domain " + from_domain + " has no MX records, unusual for a legitimate sender")

    for url_finding in url_findings:
        if url_finding["suspicious"]:
            problems.append(
                "Suspicious URL in body: " + url_finding["url"]
                + " (" + "; ".join(url_finding["reasons"]) + ")"
            )

    score = len(problems) * 20
    if score > 100:
        score = 100

    if score >= 60:
        verdict = "HIGH RISK — strong indicators (limited analysis)"
    elif score >= 20:
        verdict = "SUSPICIOUS — review manually (limited analysis)"
    else:
        verdict = "LOW RISK — no strong indicators found (limited analysis)"

    return {
        "subject": None,
        "from_header": None,
        "from_domain": from_domain,
        "hop_count": 0,
        "hops": [],
        "origin_ip": None,
        "origin_hop": None,
        "authentication": {"spf": "not available", "dkim": "not available", "dmarc": "not available"},
        "problems": problems,
        "score": score,
        "verdict": verdict,
        "analysis_completeness": completeness,
        "limitations": limitations,
        "domain_intelligence": domain_intelligence,
        "url_findings": url_findings,
        "origin": None,
    }


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python partial_analysis.py <file.txt>")
    else:
        handle = open(sys.argv[1], "r", encoding="utf-8", errors="ignore")
        text = handle.read()
        handle.close()

        result = analyze_partial(text)
        print("Input type detected  :", detect_input_type(text))
        print("Completeness         :", result["analysis_completeness"])
        print("From domain          :", result["from_domain"])
        print("Domain intelligence  :", result["domain_intelligence"])
        print("URL findings         :", result["url_findings"])
        print("Problems             :", result["problems"])
        print("Score / Verdict      :", result["score"], "/", result["verdict"])
        print("Limitations          :")
        for limitation in result["limitations"]:
            print("  -", limitation)
