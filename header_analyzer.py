import email
import ipaddress
import re
from email.utils import parseaddr, parsedate_to_datetime


def get_domain(address_string):
    name, addr = parseaddr(address_string)
    if "@" not in addr:
        return ""
    domain = addr.split("@")[-1]
    return domain.lower().strip(">").strip()


def find_ips(text):
    found = []
    pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    for match in re.findall(pattern, text):
        try:
            ip = ipaddress.ip_address(match)
        except ValueError:
            continue
        found.append(ip)
    return found


def is_public_ip(ip):
    if ip.is_private:
        return False
    if ip.is_loopback:
        return False
    if ip.is_reserved:
        return False
    if ip.is_link_local:
        return False
    return True


def parse_received_chain(msg):
    hops = []
    raw_headers = msg.get_all("Received")
    if raw_headers is None:
        return hops

    ordered = list(reversed(raw_headers))

    position = 1
    for raw in ordered:
        flat = " ".join(raw.split())

        timestamp = None
        if ";" in flat:
            date_part = flat.rsplit(";", 1)[1].strip()
            try:
                timestamp = parsedate_to_datetime(date_part)
            except (TypeError, ValueError):
                timestamp = None

        public_ips = []
        for ip in find_ips(flat):
            if is_public_ip(ip):
                public_ips.append(str(ip))

        from_host = ""
        match = re.search(r"from\s+([A-Za-z0-9\.\-]+)", flat)
        if match:
            from_host = match.group(1).lower()

        hop = {
            "position": position,
            "raw": flat,
            "from_host": from_host,
            "public_ips": public_ips,
            "timestamp": timestamp,
        }
        hops.append(hop)
        position = position + 1

    return hops


def find_origin_ip(hops):
    for hop in hops:
        if len(hop["public_ips"]) > 0:
            return hop["public_ips"][0], hop["position"]
    return None, None


def check_timestamp_order(hops):
    problems = []
    previous_time = None
    previous_position = None

    for hop in hops:
        current_time = hop["timestamp"]
        if current_time is None:
            continue
        if previous_time is not None:
            if current_time < previous_time:
                gap = (previous_time - current_time).total_seconds()
                problems.append(
                    "Hop " + str(hop["position"]) + " is timestamped "
                    + str(int(gap)) + " seconds BEFORE hop "
                    + str(previous_position) + " which came earlier in the chain"
                )
        previous_time = current_time
        previous_position = hop["position"]

    return problems


def check_address_alignment(msg):
    problems = []

    from_domain = get_domain(msg.get("From", ""))
    return_domain = get_domain(msg.get("Return-Path", ""))
    reply_domain = get_domain(msg.get("Reply-To", ""))

    message_id = msg.get("Message-ID", "")
    id_domain = ""
    if "@" in message_id:
        id_domain = message_id.split("@")[-1].strip(">").strip().lower()

    if from_domain == "":
        problems.append("No usable From address found")
        return problems, from_domain

    if return_domain != "" and return_domain != from_domain:
        problems.append(
            "Return-Path domain (" + return_domain
            + ") does not match From domain (" + from_domain + ")"
        )

    if reply_domain != "" and reply_domain != from_domain:
        problems.append(
            "Reply-To domain (" + reply_domain
            + ") does not match From domain (" + from_domain + ")"
        )

    if id_domain != "" and from_domain not in id_domain:
        problems.append(
            "Message-ID domain (" + id_domain
            + ") does not match From domain (" + from_domain + ")"
        )

    return problems, from_domain


def check_authentication(msg):
    results = {"spf": "not found", "dkim": "not found", "dmarc": "not found"}

    header = msg.get("Authentication-Results", "")
    if header == "":
        return results

    lowered = header.lower()

    for key in ["spf", "dkim", "dmarc"]:
        match = re.search(key + r"=([a-z]+)", lowered)
        if match:
            results[key] = match.group(1)

    return results


def analyze(raw_bytes):
    msg = email.message_from_bytes(raw_bytes)

    hops = parse_received_chain(msg)
    origin_ip, origin_hop = find_origin_ip(hops)
    timestamp_problems = check_timestamp_order(hops)
    address_problems, from_domain = check_address_alignment(msg)
    auth = check_authentication(msg)

    auth_problems = []
    if auth["spf"] == "fail" or auth["spf"] == "softfail":
        auth_problems.append("SPF check failed — sender not authorised for this domain")
    if auth["dkim"] == "fail":
        auth_problems.append("DKIM signature failed — message body or headers were altered")
    if auth["dmarc"] == "fail":
        auth_problems.append("DMARC alignment failed — classic spoofing indicator")

    all_problems = timestamp_problems + address_problems + auth_problems

    score = 0
    score = score + len(timestamp_problems) * 30
    score = score + len(address_problems) * 15
    score = score + len(auth_problems) * 20
    if score > 100:
        score = 100

    if score >= 60:
        verdict = "HIGH RISK — strong forgery indicators"
    elif score >= 30:
        verdict = "SUSPICIOUS — review manually"
    else:
        verdict = "LOW RISK — no forgery indicators found"

    report = {
        "subject": msg.get("Subject", ""),
        "from_header": msg.get("From", ""),
        "from_domain": from_domain,
        "hop_count": len(hops),
        "hops": hops,
        "origin_ip": origin_ip,
        "origin_hop": origin_hop,
        "authentication": auth,
        "problems": all_problems,
        "score": score,
        "verdict": verdict,
    }
    return report


def print_report(report):
    print("=" * 62)
    print("EMAIL HEADER FORENSIC REPORT")
    print("=" * 62)
    print("Subject      :", report["subject"])
    print("From         :", report["from_header"])
    print("From domain  :", report["from_domain"])
    print()

    print("RELAY PATH (oldest hop first)")
    print("-" * 62)
    for hop in report["hops"]:
        ips = ", ".join(hop["public_ips"])
        if ips == "":
            ips = "no public IP"
        time_text = "no timestamp"
        if hop["timestamp"] is not None:
            time_text = str(hop["timestamp"])
        print("  Hop", hop["position"], "|", hop["from_host"], "|", ips)
        print("        ", time_text)
    print()

    print("ORIGIN")
    print("-" * 62)
    if report["origin_ip"] is None:
        print("  No public originating IP found")
    else:
        print("  Earliest public IP :", report["origin_ip"])
        print("  Found at hop       :", report["origin_hop"])
    print()

    print("AUTHENTICATION")
    print("-" * 62)
    print("  SPF   :", report["authentication"]["spf"])
    print("  DKIM  :", report["authentication"]["dkim"])
    print("  DMARC :", report["authentication"]["dmarc"])
    print()

    print("FINDINGS")
    print("-" * 62)
    if len(report["problems"]) == 0:
        print("  None")
    else:
        for problem in report["problems"]:
            print("  -", problem)
    print()

    print("SCORE   :", report["score"], "/ 100")
    print("VERDICT :", report["verdict"])
    print("=" * 62)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python header_analyzer.py <file.eml>")
    else:
        path = sys.argv[1]
        handle = open(path, "rb")
        data = handle.read()
        handle.close()
        result = analyze(data)
        print_report(result)
