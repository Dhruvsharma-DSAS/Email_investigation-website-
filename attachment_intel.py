# NEVER open, render, execute, or fetch any attachment analysed by this
# file. Every function here does static byte-level inspection only.

import email
import hashlib
import io
import json
import os
import tempfile
import urllib.error
import urllib.request
import zipfile

from dotenv import load_dotenv

MAGIC_SIGNATURES = [
    (b"%PDF-", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"PK\x03\x04", "zip_or_office_ooxml"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"),
    (b"MZ", "exe"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
]

MIME_TO_EXPECTED_TYPES = {
    "application/pdf": ["pdf"],
    "image/png": ["png"],
    "image/jpeg": ["jpeg"],
    "application/zip": ["zip_or_office_ooxml"],
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ["zip_or_office_ooxml"],
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ["zip_or_office_ooxml"],
    "application/msword": ["ole2"],
    "application/vnd.ms-excel": ["ole2"],
    "application/x-msdownload": ["exe"],
}

SUSPICIOUS_DOUBLE_EXTENSIONS = ["exe", "scr", "bat", "cmd", "com", "pif", "vbs", "js", "jar", "msi", "ps1"]

PDF_ACTIVE_CONTENT_MARKERS = [b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch", b"/EmbeddedFile", b"/AA"]

OFFICE_MACRO_TYPES = ["ole2", "zip_or_office_ooxml"]


def sha256_hash(payload_bytes):
    return hashlib.sha256(payload_bytes).hexdigest()


def detect_actual_type(payload_bytes):
    for signature, type_name in MAGIC_SIGNATURES:
        if payload_bytes.startswith(signature):
            return type_name

    return "unknown"


def check_mime_mismatch(declared_content_type, payload_bytes):
    actual_type = detect_actual_type(payload_bytes)

    if declared_content_type not in MIME_TO_EXPECTED_TYPES:
        return {"actual_type": actual_type, "mismatch": False}

    expected_types = MIME_TO_EXPECTED_TYPES[declared_content_type]
    mismatch = actual_type not in expected_types

    return {"actual_type": actual_type, "mismatch": mismatch}


def check_double_extension(filename):
    parts = filename.lower().split(".")
    if len(parts) < 3:
        return {"is_double_extension": False, "reason": None}

    last_extension = parts[-1]
    second_last_extension = parts[-2]

    if last_extension in SUSPICIOUS_DOUBLE_EXTENSIONS and second_last_extension not in SUSPICIOUS_DOUBLE_EXTENSIONS:
        reason = (
            filename + " has a hidden executable extension (." + last_extension
            + ") after what looks like a document extension (." + second_last_extension + ")"
        )
        return {"is_double_extension": True, "reason": reason}

    return {"is_double_extension": False, "reason": None}


def scan_pdf_for_active_content(payload_bytes):
    found_markers = []
    for marker in PDF_ACTIVE_CONTENT_MARKERS:
        if marker in payload_bytes:
            found_markers.append(marker.decode("ascii"))

    return found_markers


def scan_office_macros(payload_bytes):
    from oletools.olevba import VBA_Parser

    temp_file = tempfile.NamedTemporaryFile(suffix=".bin", delete=False)
    temp_path = temp_file.name
    temp_file.write(payload_bytes)
    temp_file.close()

    try:
        vba_parser = VBA_Parser(temp_path)
        has_macros = vba_parser.detect_vba_macros()

        auto_exec_keywords = []
        suspicious_keywords = []
        if has_macros:
            for result_type, keyword, description in vba_parser.analyze_macros():
                if result_type == "AutoExec":
                    auto_exec_keywords.append(keyword)
                elif result_type == "Suspicious":
                    suspicious_keywords.append(keyword)

        vba_parser.close()

        return {
            "has_macros": has_macros,
            "auto_exec_keywords": auto_exec_keywords,
            "suspicious_keywords": suspicious_keywords,
            "error": None,
        }
    except Exception as error:
        return {
            "has_macros": False,
            "auto_exec_keywords": [],
            "suspicious_keywords": [],
            "error": "Could not analyse this file for macros: " + str(error),
        }
    finally:
        os.unlink(temp_path)


def list_archive_entries(payload_bytes):
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload_bytes))
        entry_names = archive.namelist()
        archive.close()
        return {"is_archive": True, "entry_names": entry_names, "error": None}
    except zipfile.BadZipFile:
        return {"is_archive": False, "entry_names": [], "error": None}
    except Exception as error:
        return {"is_archive": False, "entry_names": [], "error": str(error)}


def virustotal_hash_lookup(sha256_hex):
    load_dotenv()
    api_key = os.environ.get("VIRUSTOTAL_KEY")

    if api_key is None or api_key.strip() == "":
        return None

    url = "https://www.virustotal.com/api/v3/files/" + sha256_hex
    request = urllib.request.Request(url, headers={"x-apikey": api_key.strip()})

    try:
        response = urllib.request.urlopen(request, timeout=10)
        data = json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return {"found": False, "malicious_count": None, "total_engines": None, "error": None}
        return {
            "found": False, "malicious_count": None, "total_engines": None,
            "error": "VirusTotal lookup failed with HTTP " + str(error.code),
        }
    except Exception as error:
        return {
            "found": False, "malicious_count": None, "total_engines": None,
            "error": "VirusTotal lookup failed: " + str(error),
        }

    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    total_engines = sum(stats.values()) if len(stats) > 0 else None

    return {
        "found": True,
        "malicious_count": stats.get("malicious", 0),
        "total_engines": total_engines,
        "error": None,
    }


def analyze_attachment(filename, declared_content_type, payload_bytes, do_virustotal_lookup=False):
    file_hash = sha256_hash(payload_bytes)
    mime_check = check_mime_mismatch(declared_content_type, payload_bytes)
    extension_check = check_double_extension(filename)
    actual_type = mime_check["actual_type"]

    pdf_active_content_markers = None
    if actual_type == "pdf":
        pdf_active_content_markers = scan_pdf_for_active_content(payload_bytes)

    macro_findings = None
    if actual_type in OFFICE_MACRO_TYPES:
        macro_findings = scan_office_macros(payload_bytes)

    archive_findings = None
    if actual_type == "zip_or_office_ooxml":
        candidate_archive = list_archive_entries(payload_bytes)
        if candidate_archive["is_archive"]:
            archive_findings = candidate_archive
    elif actual_type in ("rar", "7z"):
        archive_findings = {
            "is_archive": True, "entry_names": None,
            "error": "Archive format not supported for entry listing (zip-based archives only)",
        }

    virustotal_result = None
    if do_virustotal_lookup:
        virustotal_result = virustotal_hash_lookup(file_hash)

    problems = []
    if mime_check["mismatch"]:
        problems.append(
            "Declared type " + declared_content_type + " does not match actual "
            "file content (detected as " + actual_type + ")"
        )
    if extension_check["is_double_extension"]:
        problems.append(extension_check["reason"])
    if pdf_active_content_markers is not None and len(pdf_active_content_markers) > 0:
        problems.append("PDF contains active content markers: " + ", ".join(pdf_active_content_markers))
    if macro_findings is not None and macro_findings["has_macros"]:
        macro_problem = "Document contains macros"
        if len(macro_findings["auto_exec_keywords"]) > 0:
            macro_problem += ", with auto-execute triggers: " + ", ".join(macro_findings["auto_exec_keywords"])
        problems.append(macro_problem)
    if virustotal_result is not None and virustotal_result["found"] and virustotal_result["malicious_count"] > 0:
        problems.append(
            "VirusTotal flags this hash as malicious by "
            + str(virustotal_result["malicious_count"]) + "/" + str(virustotal_result["total_engines"])
            + " engines"
        )

    return {
        "filename": filename,
        "sha256": file_hash,
        "declared_content_type": declared_content_type,
        "actual_type": actual_type,
        "mime_mismatch": mime_check["mismatch"],
        "double_extension": extension_check["is_double_extension"],
        "pdf_active_content_markers": pdf_active_content_markers,
        "macro_findings": macro_findings,
        "archive_entries": archive_findings,
        "virustotal": virustotal_result,
        "problems": problems,
    }


def extract_attachments(raw_email_bytes):
    message = email.message_from_bytes(raw_email_bytes)

    attachments = []
    for part in message.walk():
        content_disposition = part.get_content_disposition()
        filename = part.get_filename()

        if content_disposition != "attachment" and filename is None:
            continue

        payload = part.get_payload(decode=True)
        if payload is None:
            continue

        attachments.append({
            "filename": filename if filename is not None else "unnamed_attachment",
            "declared_content_type": part.get_content_type(),
            "payload": payload,
        })

    return attachments


def analyze_attachments(raw_email_bytes, do_virustotal_lookup=False):
    attachments = extract_attachments(raw_email_bytes)

    findings = []
    for attachment in attachments:
        findings.append(analyze_attachment(
            attachment["filename"],
            attachment["declared_content_type"],
            attachment["payload"],
            do_virustotal_lookup=do_virustotal_lookup,
        ))

    return findings


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python attachment_intel.py <file.eml>")
    else:
        handle = open(sys.argv[1], "rb")
        raw_bytes = handle.read()
        handle.close()

        results = analyze_attachments(raw_bytes)

        print("=" * 62)
        print("ATTACHMENT ANALYSIS")
        print("=" * 62)
        if len(results) == 0:
            print("No attachments found.")
        for result in results:
            print("File          :", result["filename"])
            print("SHA-256       :", result["sha256"])
            print("Declared type :", result["declared_content_type"])
            print("Actual type   :", result["actual_type"])
            print("MIME mismatch :", result["mime_mismatch"])
            print("Double ext.   :", result["double_extension"])
            print("PDF markers   :", result["pdf_active_content_markers"])
            print("Macros        :", result["macro_findings"])
            print("Archive       :", result["archive_entries"])
            print("Problems      :", result["problems"])
            print("-" * 62)
