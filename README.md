# Email Threat Detection and Forensic Intelligence Platform

SIH 2026 — Problem Statement SIH26106 (AICTE Cyber Security Cell, Blockchain & Cybersecurity theme).

See `CLAUDE.md` for the full design rules, architecture, and code style
this project follows.

## Setup

Always work inside the project's virtual environment — never install
packages globally.

```
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Every command in this README (`python header_analyzer.py ...`, etc.)
assumes `.venv` is activated first.

## GeoLite2 databases (required for geo_intel.py)

`geo_intel.py` reads two local MaxMind GeoLite2 database files. It does
not call any web API.

1. Create a free MaxMind account: https://www.maxmind.com/en/geolite2/signup
2. Download **GeoLite2-City** and **GeoLite2-ASN** in `.mmdb` format from
   your account's download page (or via the account ID + license key
   with the download API — see below).
3. Place both files in the `data/` folder:
   - `data/GeoLite2-City.mmdb`
   - `data/GeoLite2-ASN.mmdb`

If these files are missing, `lookup()` returns a dict with a
`"database not available"` error message instead of crashing.

`data/*.mmdb` is in `.gitignore` — these files are large and the
MaxMind licence restricts redistribution, so they are never committed.

Download via account ID + license key:

```
curl -L -u "<account_id>:<license_key>" \
  -o GeoLite2-City.tar.gz \
  "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"
curl -L -u "<account_id>:<license_key>" \
  -o GeoLite2-ASN.tar.gz \
  "https://download.maxmind.com/geoip/databases/GeoLite2-ASN/download?suffix=tar.gz"
```

Then extract the `.mmdb` file out of each tarball into `data/`.

EULA note: MaxMind requires deleting outdated GeoLite databases within
30 days of a new release. Re-download before the finals so the data is
current if a judge asks.

## TOR exit node list (required for is_tor_exit())

`geo_intel.py` checks the origin IP against a local plain-text list of
known TOR exit node IPs, one per line, at `data/tor_exits.txt`. This
list is loaded once at import time, not re-read on every lookup, and is
not fetched at runtime.

Download a current list from the official TOR Project exit list service:
https://check.torproject.org/torbulkexitlist

Save the downloaded file as `data/tor_exits.txt`. If the file is
missing, `is_tor_exit()` returns `False` rather than crashing.

## Domain intelligence (RDAP)

`domain_intel.py` looks up domain registration date, registrar, and
nameservers via RDAP (`https://rdap.org/domain/<domain>`) — no API key
needed. Every lookup is cached in a PostgreSQL table
(`domain_intel_cache`) so the same domain is never looked up twice.

Set `DATABASE_URL` before using it, e.g.:

```
export DATABASE_URL="postgresql://user@localhost:5432/cyco"
```

## Blockchain evidence anchoring (Polygon Amoy)

`anchor.py` writes Merkle roots to `contracts/EvidenceAnchor.sol`,
deployed on Polygon Amoy testnet. Full setup (Alchemy RPC, MetaMask
wallet, faucet, Remix deployment) is in `BLOCKCHAIN_SETUP.md` — most of
it is manual browser steps.

```
python anchor.py status
python anchor.py submit <day_number> <64_char_hex_root>
python anchor.py verify <day_number>
```

## Training data

See `DATASETS.md` for corpus sources, the security precautions for
handling live phishing corpora, and the Hindi/Hinglish data-building
protocol.

```
python build_dataset.py phishing_pot.csv spamassassin.csv enron_sample.csv
```

Outputs `data/train.csv` and `data/test.csv`, split by campaign (not by
message) so near-identical phishing template variants never leak across
the split.

## Running the web app

Two servers, in two terminals, both from the project root:

```
# Terminal 1 — backend (from CYCO/, with .venv activated)
uvicorn api:app --reload --port 8000

# Terminal 2 — frontend
cd frontend
npm install   # first time only
npm run dev
```

Open **http://localhost:5173** in a browser. Upload a `.eml` file or
paste raw headers, and you'll be taken to the report page.

The backend must be running on port 8000 — the frontend calls
`http://localhost:8000` directly (see `API_BASE_URL` in
`frontend/src/pages/UploadPage.jsx`).

## AI summaries and intent classification (optional)

`ai_analyst.py` uses Gemini (free tier) to write a plain-English
summary of findings and classify likely scam intent. It is advisory
only — never overrides the deterministic header score — and the whole
product works with it disabled. Set `GEMINI_API_KEY` in `.env` to
enable it; leave it blank and both functions degrade cleanly (a
template-generated summary, `None` for intent).

```
python ai_analyst.py
```

## Multi-format ingestion and attachments

`/analyze` accepts `.eml`, `.msg` (Outlook, via extract-msg), `.mbox`
(stdlib `mailbox`, capped at 50 messages, returns a list of reports),
and `.pdf` (text extraction only — a printed email has no Received
chain, so it always gets a `"minimal"` completeness report). Format is
detected by magic bytes first, filename extension as fallback
(`ingest.py`).

`attachment_intel.py` never opens, renders, executes, or fetches an
attachment — SHA-256 hash, MIME-vs-actual-bytes mismatch, double
extension check, PDF active-content marker scan, static macro
detection (oletools, never executes), zip entry listing (never
extracts), and an optional hash-only VirusTotal lookup.

```
python attachment_intel.py path/to/email.eml
```

## Degraded analysis (pasted body text, no headers)

If pasted text has no `Received:` headers, `/analyze` and
`/analyze-raw` automatically fall back to a limited analysis
(`partial_analysis.py`): RDAP + SPF/DMARC/MX DNS checks on the sender
domain if one can be found, plus lexical URL analysis. Origin is
always `null` in this mode — the sender's domain is never resolved to
an IP and presented as origin, since that would be the domain's web
server, not the sending machine. The frontend shows a prominent banner
explaining what's unavailable and why.

## RAG-grounded explanations (optional)

`rag_advisor.py` grounds findings explanations in trusted reference
documents instead of the model's memory. Runs entirely locally
(sentence-transformers embeddings, ChromaDB storage) except for the
generation step, which reuses the Gemini integration in
`ai_analyst.py`. It never decides a verdict — that's still purely
deterministic — and only ever explains findings already established.
Every generated line must cite a real source file; uncited or
falsely-cited lines are stripped, and any fabricated IP, domain, or
CVE gets the whole explanation discarded in favour of a plain-list
template. Add trusted documents to `data/reference/` and run:

```
python rag_advisor.py
```

## Usage

```
python header_analyzer.py path/to/email.eml
python geo_intel.py 8.8.8.8
python domain_intel.py google.com
python anchor.py status
python build_dataset.py <input1.csv> [input2.csv ...]
python rag_advisor.py
```
