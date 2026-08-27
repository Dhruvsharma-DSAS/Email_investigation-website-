# Security model: collection 2 ("cases") stores attacker-written email
# bodies. It is used ONLY for embedding similarity search (find_similar_cases)
# and is NEVER passed to an LLM, in a system prompt or otherwise.
# explain_findings() only ever retrieves from collection 1 ("reference"),
# which holds trusted, human-supplied reference documents.

import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone

import chromadb
from sentence_transformers import SentenceTransformer

import ai_analyst

CHROMA_PERSIST_DIR = os.path.join("data", "chroma")
REFERENCE_DOCS_DIR = os.path.join("data", "reference")
EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"
REFERENCE_COLLECTION_NAME = "reference"
CASES_COLLECTION_NAME = "cases"

CHUNK_SIZE_WORDS = 375
CHUNK_OVERLAP_WORDS = 40

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CITATION_PATTERN = re.compile(r"\[([a-zA-Z0-9_\-\.]+)\]\s*$")

EXPLAIN_SYSTEM_INSTRUCTION = (
    "You explain email forensic findings to a security analyst, grounded "
    "ONLY in the reference excerpts you are given. You are given a JSON "
    "object of facts already extracted by deterministic code, and a set of "
    "trusted reference excerpts, each labelled with its source filename. "
    "Write your explanation as a list of short lines, one claim per line, "
    "each ending with the source filename of the excerpt that supports it "
    "in square brackets, for example: "
    "'- Attackers commonly use lookalike domains to spoof a trusted brand. "
    "[phishing_bec_awareness_guidance.md]'. Only cite filenames that appear "
    "in the excerpts you were given. Do not write any line without a "
    "citation. Do not add any IP address, domain name, or CVE identifier "
    "that is not present in the facts JSON or the reference excerpts. Do "
    "not draw on any other knowledge."
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("rag_advisor")

_embedding_model_cache = None
_chroma_client_cache = None


def get_embedding_model():
    global _embedding_model_cache
    if _embedding_model_cache is None:
        _embedding_model_cache = SentenceTransformer(EMBEDDING_MODEL_NAME)
    return _embedding_model_cache


def get_chroma_client():
    global _chroma_client_cache
    if _chroma_client_cache is None:
        os.makedirs(CHROMA_PERSIST_DIR, exist_ok=True)
        _chroma_client_cache = chromadb.PersistentClient(path=CHROMA_PERSIST_DIR)
    return _chroma_client_cache


def get_collection(name):
    client = get_chroma_client()
    return client.get_or_create_collection(name)


def chunk_text(text, chunk_size_words=CHUNK_SIZE_WORDS, overlap_words=CHUNK_OVERLAP_WORDS):
    words = text.split()
    if len(words) == 0:
        return []

    chunks = []
    start = 0
    while start < len(words):
        end = start + chunk_size_words
        chunks.append(" ".join(words[start:end]))
        if end >= len(words):
            break
        start = end - overlap_words

    return chunks


def index_reference_docs():
    if not os.path.isdir(REFERENCE_DOCS_DIR):
        logger.warning("Reference docs directory %s does not exist, nothing to index", REFERENCE_DOCS_DIR)
        return 0

    collection = get_collection(REFERENCE_COLLECTION_NAME)
    model = get_embedding_model()

    indexed_chunk_count = 0
    for filename in sorted(os.listdir(REFERENCE_DOCS_DIR)):
        file_path = os.path.join(REFERENCE_DOCS_DIR, filename)
        if not os.path.isfile(file_path):
            continue

        handle = open(file_path, "r", encoding="utf-8", errors="ignore")
        text = handle.read()
        handle.close()

        chunks = chunk_text(text)
        for chunk_index, chunk in enumerate(chunks):
            chunk_id = filename + "_chunk_" + str(chunk_index)
            embedding = model.encode(chunk).tolist()

            collection.upsert(
                ids=[chunk_id],
                embeddings=[embedding],
                documents=[chunk],
                metadatas=[{"source_filename": filename, "section": chunk_index}],
            )
            indexed_chunk_count = indexed_chunk_count + 1

    return indexed_chunk_count


def index_case(report, body):
    collection = get_collection(CASES_COLLECTION_NAME)
    model = get_embedding_model()

    case_id = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()[:16]
    embedding = model.encode(body).tolist()

    origin = report.get("origin")
    origin_isp = None
    origin_ip = None
    if origin is not None:
        origin_isp = origin.get("isp")
        origin_ip = origin.get("ip")

    metadata = {
        "verdict": report.get("verdict") or "",
        "score": report.get("score") or 0,
        "origin_isp": origin_isp or "",
        "origin_ip": origin_ip or "",
        "date_indexed": datetime.now(timezone.utc).isoformat(),
    }

    collection.upsert(
        ids=[case_id],
        embeddings=[embedding],
        documents=[body],
        metadatas=[metadata],
    )

    return case_id


def find_similar_cases(body, k=5):
    collection = get_collection(CASES_COLLECTION_NAME)
    case_count = collection.count()

    if case_count == 0:
        return []

    model = get_embedding_model()
    query_embedding = model.encode(body).tolist()
    results = collection.query(query_embeddings=[query_embedding], n_results=min(k, case_count))

    similar_cases = []
    ids = results["ids"][0]
    distances = results["distances"][0]
    metadatas = results["metadatas"][0]
    documents = results["documents"][0]

    for index in range(len(ids)):
        similarity_score = 1.0 / (1.0 + distances[index])
        similar_cases.append({
            "case_id": ids[index],
            "similarity_score": similarity_score,
            "metadata": metadatas[index],
            "body_excerpt": documents[index][:200],
        })

    return similar_cases


def retrieve_reference_chunks(report, k=5):
    collection = get_collection(REFERENCE_COLLECTION_NAME)
    chunk_count = collection.count()

    if chunk_count == 0:
        return []

    query_text = (report.get("verdict") or "") + " " + "; ".join(report.get("problems", []))
    if query_text.strip() == "":
        return []

    model = get_embedding_model()
    query_embedding = model.encode(query_text).tolist()
    results = collection.query(query_embeddings=[query_embedding], n_results=min(k, chunk_count))

    chunks = []
    ids = results["ids"][0]
    documents = results["documents"][0]
    metadatas = results["metadatas"][0]
    for index in range(len(ids)):
        chunks.append({"filename": metadatas[index]["source_filename"], "text": documents[index]})

    return chunks


def build_template_explanation(report):
    problems = report.get("problems", [])
    if len(problems) == 0:
        return "No forgery indicators were found in this email."

    return "\n".join(["- " + problem for problem in problems])


def filter_cited_lines(raw_text, known_filenames):
    kept_lines = []
    for line in raw_text.splitlines():
        stripped_line = line.strip()
        if stripped_line == "":
            continue

        match = CITATION_PATTERN.search(stripped_line)
        if match is None:
            continue

        if match.group(1) not in known_filenames:
            continue

        kept_lines.append(stripped_line)

    return kept_lines


def collect_known_facts_from_chunks(chunk_texts):
    combined_text = "\n".join(chunk_texts)
    ips = set(ai_analyst.IP_PATTERN.findall(combined_text))
    domains = set(domain.lower() for domain in ai_analyst.DOMAIN_PATTERN.findall(combined_text))
    cves = set(cve.upper() for cve in CVE_PATTERN.findall(combined_text))
    return ips, domains, cves


def explanation_contains_unknown_facts(text, known_ips, known_domains, known_cves):
    for ip in ai_analyst.IP_PATTERN.findall(text):
        if ip not in known_ips:
            return True

    for domain in ai_analyst.DOMAIN_PATTERN.findall(text):
        if domain.lower() not in known_domains:
            return True

    for cve in CVE_PATTERN.findall(text):
        if cve.upper() not in known_cves:
            return True

    return False


def explain_findings(report):
    reference_chunks = retrieve_reference_chunks(report)

    if len(reference_chunks) == 0:
        return build_template_explanation(report)

    client, config = ai_analyst.build_client(EXPLAIN_SYSTEM_INSTRUCTION)

    if client is None:
        return build_template_explanation(report)

    facts_payload = {
        "verdict": report.get("verdict"),
        "score": report.get("score"),
        "problems": report.get("problems", []),
    }

    known_filenames = set()
    excerpts_text = ""
    for chunk in reference_chunks:
        excerpts_text += "--- " + chunk["filename"] + " ---\n" + chunk["text"] + "\n\n"
        known_filenames.add(chunk["filename"])

    user_message = "Facts:\n" + json.dumps(facts_payload, indent=2) + "\n\nReference excerpts:\n" + excerpts_text

    try:
        response = client.models.generate_content(
            model=ai_analyst.GEMINI_MODEL_NAME,
            contents=user_message,
            config=config,
        )
        raw_text = response.text.strip()
    except Exception as error:
        logger.warning(
            "Gemini call failed in explain_findings (%s): %s",
            type(error).__name__, error,
        )
        return build_template_explanation(report)

    cited_lines = filter_cited_lines(raw_text, known_filenames)

    if len(cited_lines) == 0:
        logger.warning("explain_findings response had no validly-cited lines, falling back to template")
        return build_template_explanation(report)

    kept_text = "\n".join(cited_lines)

    known_ips, known_domains = ai_analyst.collect_known_facts(report)
    chunk_ips, chunk_domains, chunk_cves = collect_known_facts_from_chunks(
        [chunk["text"] for chunk in reference_chunks]
    )
    known_ips = known_ips | chunk_ips
    known_domains = known_domains | chunk_domains

    if explanation_contains_unknown_facts(kept_text, known_ips, known_domains, chunk_cves):
        logger.warning(
            "explain_findings response contained a fact not present in the "
            "report or reference chunks, discarding it and using the "
            "template fallback instead"
        )
        return build_template_explanation(report)

    return kept_text


if __name__ == "__main__":
    import api

    indexed_count = index_reference_docs()
    print("Indexed", indexed_count, "reference chunks from", REFERENCE_DOCS_DIR)

    sample_path = "samples/02_tor_origin_phishing.eml"
    handle = open(sample_path, "rb")
    raw_bytes = handle.read()
    handle.close()

    report = api.build_report_response(raw_bytes)

    print()
    print("=" * 62)
    print("RAG ADVISOR TEST -", sample_path)
    print("=" * 62)
    print("Verdict:", report["verdict"])
    print("Score  :", report["score"])
    print()

    print("-- explain_findings() --")
    print(explain_findings(report))
