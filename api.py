from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import ai_analyst
import geo_intel
import header_analyzer
import ingest
import partial_analysis

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_UPLOAD_BYTES = 10 * 1024 * 1024


class RawHeadersRequest(BaseModel):
    headers: str


def convert_hops_for_json(hops):
    converted_hops = []
    for hop in hops:
        timestamp = hop["timestamp"]
        if timestamp is None:
            timestamp_text = None
        else:
            timestamp_text = timestamp.isoformat()

        converted_hops.append({
            "position": hop["position"],
            "from_host": hop["from_host"],
            "public_ips": hop["public_ips"],
            "timestamp": timestamp_text,
        })
    return converted_hops


def build_origin_panel(origin_ip):
    if origin_ip is None:
        return None

    geo_result = geo_intel.lookup(origin_ip)
    infrastructure_type = geo_intel.classify_infrastructure(geo_result["asn_organisation"])
    tor_status = geo_intel.is_tor_exit(origin_ip)
    confidence, explanation = geo_intel.attribution_confidence(infrastructure_type, tor_status)

    return {
        "ip": origin_ip,
        "country": geo_result["country"],
        "city": geo_result["city"],
        "isp": geo_result["asn_organisation"],
        "infrastructure_type": infrastructure_type,
        "tor_status": tor_status,
        "attribution_confidence": confidence,
        "attribution_explanation": explanation,
        "geo_error": geo_result["error"],
    }


def build_report_response(raw_bytes):
    report = header_analyzer.analyze(raw_bytes)

    response = {
        "subject": report["subject"],
        "from_header": report["from_header"],
        "from_domain": report["from_domain"],
        "hops": convert_hops_for_json(report["hops"]),
        "origin_ip": report["origin_ip"],
        "origin_hop": report["origin_hop"],
        "authentication": report["authentication"],
        "problems": report["problems"],
        "score": report["score"],
        "verdict": report["verdict"],
        "origin": build_origin_panel(report["origin_ip"]),
        "analysis_completeness": "full",
        "limitations": [],
    }
    return response


def decode_text_best_effort(raw_bytes):
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes.decode("utf-8", errors="ignore")


def add_ai_analysis(report, body_text):
    report["ai_summary"] = ai_analyst.summarise_findings(report)
    report["ai_intent"] = ai_analyst.classify_intent(body_text)
    report["ai_available"] = ai_analyst.get_api_key() is not None
    return report


def route_analysis(raw_bytes, include_ai=True):
    raw_text = decode_text_best_effort(raw_bytes)
    input_type = partial_analysis.detect_input_type(raw_text)

    if input_type == "full_headers":
        report = build_report_response(raw_bytes)
        body_text = ai_analyst.get_email_body(raw_bytes)
    else:
        report = partial_analysis.analyze_partial(raw_text)
        body_text = raw_text

    if include_ai:
        add_ai_analysis(report, body_text)

    return report


def empty_pdf_report():
    return {
        "subject": None,
        "from_header": None,
        "from_domain": None,
        "hop_count": 0,
        "hops": [],
        "origin_ip": None,
        "origin_hop": None,
        "authentication": {"spf": "not available", "dkim": "not available", "dmarc": "not available"},
        "problems": [],
        "score": 0,
        "verdict": "UNKNOWN — no text could be extracted from this PDF",
        "analysis_completeness": "minimal",
        "limitations": [
            "No text could be extracted from this PDF. It may be a scanned "
            "image rather than a text-based PDF."
        ],
        "domain_intelligence": None,
        "url_findings": [],
        "origin": None,
    }


PDF_LIMITATION = (
    "This report was generated from a PDF. Printed or exported emails do "
    "not contain routing (Received) headers, and PDF text extraction may "
    "alter formatting or lose header structure present in the original "
    "message."
)


def route_pdf_analysis(pdf_bytes):
    extracted_text = ingest.extract_text_from_pdf(pdf_bytes)

    if extracted_text.strip() == "":
        report = empty_pdf_report()
        report["ai_summary"] = "No text could be extracted from this PDF, so no AI analysis could be performed."
        report["ai_intent"] = None
        report["ai_available"] = ai_analyst.get_api_key() is not None
        return report

    report = partial_analysis.analyze_partial(extracted_text)
    report["analysis_completeness"] = "minimal"
    report["limitations"] = [PDF_LIMITATION] + report["limitations"]
    add_ai_analysis(report, extracted_text)
    return report


def route_upload(raw_bytes, filename):
    file_format = ingest.detect_format(raw_bytes, filename)

    if file_format == "pdf":
        return route_pdf_analysis(raw_bytes)

    if file_format == "msg":
        eml_bytes = ingest.extract_from_msg(raw_bytes)
        return route_analysis(eml_bytes)

    if file_format == "mbox":
        # AI calls are skipped per-message here — a 50-message mbox would
        # otherwise fire up to 50 sequential Gemini requests per upload.
        messages = ingest.extract_from_mbox(raw_bytes)
        return [route_analysis(message_bytes, include_ai=False) for message_bytes in messages]

    if file_format == "unknown":
        raise HTTPException(
            status_code=422,
            detail="Could not recognise this file as an email (.eml, .msg, "
            ".mbox, or .pdf).",
        )

    return route_analysis(raw_bytes)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
async def analyze_upload(file: UploadFile = File(...)):
    raw_bytes = await file.read()

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is larger than 10 MB")

    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    try:
        return route_upload(raw_bytes, file.filename)
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=422, detail="Could not parse this file as an email: " + str(error))


@app.post("/analyze-raw")
def analyze_raw(request: RawHeadersRequest):
    if request.headers.strip() == "":
        raise HTTPException(status_code=400, detail="Pasted headers are empty")

    raw_bytes = request.headers.encode("utf-8")

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Pasted content is larger than 10 MB")

    try:
        return route_analysis(raw_bytes)
    except Exception as error:
        raise HTTPException(status_code=422, detail="Could not parse the pasted headers: " + str(error))
