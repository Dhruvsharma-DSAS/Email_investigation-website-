# Graph Report - /Users/dhruvsharma/Desktop/CYCO  (2026-08-23)

## Corpus Check
- Corpus is ~11,579 words - fits in a single context window. You may not need a graph.

## Summary
- 200 nodes · 269 edges · 28 communities detected
- Extraction: 88% EXTRACTED · 11% INFERRED · 1% AMBIGUOUS · INFERRED: 29 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_API Endpoints & Honesty Rules|API Endpoints & Honesty Rules]]
- [[_COMMUNITY_Dataset Dedup Pipeline (A)|Dataset Dedup Pipeline (A)]]
- [[_COMMUNITY_FastAPI Backend Layer|FastAPI Backend Layer]]
- [[_COMMUNITY_Blockchain Anchor Client (A)|Blockchain Anchor Client (A)]]
- [[_COMMUNITY_Geolocation & Attribution Honesty|Geolocation & Attribution Honesty]]
- [[_COMMUNITY_Dataset Dedup Pipeline (B)|Dataset Dedup Pipeline (B)]]
- [[_COMMUNITY_Blockchain Anchor Client (B)|Blockchain Anchor Client (B)]]
- [[_COMMUNITY_Header Forensics Parser|Header Forensics Parser]]
- [[_COMMUNITY_React Report Page|React Report Page]]
- [[_COMMUNITY_RDAP Domain Lookup (A)|RDAP Domain Lookup (A)]]
- [[_COMMUNITY_RDAP Domain Cache (B)|RDAP Domain Cache (B)]]
- [[_COMMUNITY_Social Icon Sprite Assets|Social Icon Sprite Assets]]
- [[_COMMUNITY_Frontend App Bootstrap|Frontend App Bootstrap]]
- [[_COMMUNITY_Blockchain Setup Credentials|Blockchain Setup Credentials]]
- [[_COMMUNITY_Python Env Setup Docs|Python Env Setup Docs]]
- [[_COMMUNITY_Pre-merged Phishing Corpora|Pre-merged Phishing Corpora]]
- [[_COMMUNITY_HindiHinglish Labelling Protocol|Hindi/Hinglish Labelling Protocol]]
- [[_COMMUNITY_Favicon & Frontend App|Favicon & Frontend App]]
- [[_COMMUNITY_Report Printer Function|Report Printer Function]]
- [[_COMMUNITY_Health Check Endpoint|Health Check Endpoint]]
- [[_COMMUNITY_Domain Age Calculator|Domain Age Calculator]]
- [[_COMMUNITY_Malware Corpus Warning|Malware Corpus Warning]]
- [[_COMMUNITY_Nazario Phishing Corpus|Nazario Phishing Corpus]]
- [[_COMMUNITY_SpamAssassin Ham Corpus|SpamAssassin Ham Corpus]]
- [[_COMMUNITY_Enron Email Dataset|Enron Email Dataset]]
- [[_COMMUNITY_AI Ambiguity Scope Rule|AI Ambiguity Scope Rule]]
- [[_COMMUNITY_Hero Image Asset|Hero Image Asset]]
- [[_COMMUNITY_Vite Default Logo|Vite Default Logo]]

## God Nodes (most connected - your core abstractions)
1. `analyze` - 11 edges
2. `build` - 9 edges
3. `build()` - 8 edges
4. `submit_root` - 8 edges
5. `lookup_domain` - 8 edges
6. `ReportPage component` - 8 edges
7. `get_config()` - 7 edges
8. `connect()` - 7 edges
9. `analyze()` - 7 edges
10. `run_status_command` - 7 edges

## Surprising Connections (you probably didn't know these)
- `Rule 3: email body is untrusted attacker input` --conceptually_related_to--> `normalise_text`  [AMBIGUOUS]
  CLAUDE.md → build_dataset.py
- `Rule 6: never put email content on the blockchain` --rationale_for--> `submit_root`  [INFERRED]
  CLAUDE.md → anchor.py
- `submit_root` --semantically_similar_to--> `lookup_domain`  [INFERRED] [semantically similar]
  anchor.py → domain_intel.py
- `EvidenceAnchor.sol contract` --shares_data_with--> `EVIDENCE_ANCHOR_ABI (contract interface)`  [INFERRED]
  BLOCKCHAIN_SETUP.md → anchor.py
- `Rule 1: never use AI to extract facts` --rationale_for--> `analyze`  [INFERRED]
  CLAUDE.md → header_analyzer.py

## Hyperedges (group relationships)
- **Forensic Report Generation Pipeline** — header_analyzer_analyze, api_build_origin_panel, api_build_report_response [INFERRED 0.85]
- **Upload-to-Report Handoff via sessionStorage** — uploadpage_handlefilesubmit, uploadpage_handlerawsubmit, uploadpage_submitreport, reportpage_reportpage [INFERRED 0.80]
- **Hash-Only Evidence Anchoring Pattern** — anchor_submit_root, anchor_verify_root, claude_rule_no_email_content_onchain [INFERRED 0.75]

## Communities

### Community 0 - "API Endpoints & Honesty Rules"
Cohesion: 0.08
Nodes (30): analyze_raw endpoint (/analyze-raw), analyze_upload endpoint (/analyze), build_report_response, convert_hops_for_json, RawHeadersRequest (pydantic model), Honesty rule: current score is rule-based, not ML, Rule 1: never use AI to extract facts, Phishing Pot corpus (+22 more)

### Community 1 - "Dataset Dedup Pipeline (A)"
Cohesion: 0.15
Nodes (18): build, campaign_fingerprint, exact_key, jaccard, label_counts, load_rows, normalise_text, remove_exact_duplicates (+10 more)

### Community 2 - "FastAPI Backend Layer"
Cohesion: 0.19
Nodes (12): BaseModel, analyze_raw(), analyze_upload(), build_origin_panel(), build_report_response(), convert_hops_for_json(), RawHeadersRequest, attribution_confidence() (+4 more)

### Community 3 - "Blockchain Anchor Client (A)"
Cohesion: 0.23
Nodes (16): check_balance, connect, day_number, EVIDENCE_ANCHOR_ABI (contract interface), get_account, get_config, get_contract, normalise_root_hex (+8 more)

### Community 4 - "Geolocation & Attribution Honesty"
Cohesion: 0.14
Nodes (15): build_origin_panel, Rule 5: never claim to know the attacker's location, attribution_confidence, classify_infrastructure, database_not_available_result, is_tor_exit, load_tor_exit_nodes, lookup (+7 more)

### Community 5 - "Dataset Dedup Pipeline (B)"
Cohesion: 0.3
Nodes (13): build(), campaign_fingerprint(), exact_key(), jaccard(), label_counts(), load_rows(), normalise_text(), remove_exact_duplicates() (+5 more)

### Community 6 - "Blockchain Anchor Client (B)"
Cohesion: 0.51
Nodes (9): check_balance(), connect(), get_account(), get_config(), get_contract(), normalise_root_hex(), run_status_command(), submit_root() (+1 more)

### Community 7 - "Header Forensics Parser"
Cohesion: 0.33
Nodes (9): analyze(), check_address_alignment(), check_authentication(), check_timestamp_order(), find_ips(), find_origin_ip(), get_domain(), is_public_ip() (+1 more)

### Community 8 - "React Report Page"
Cohesion: 0.27
Nodes (6): AuthenticationPanel(), getAuthStatusClass(), getConfidenceLabel(), getRiskClass(), OriginPanel(), VerdictBanner()

### Community 9 - "RDAP Domain Lookup (A)"
Cohesion: 0.39
Nodes (7): ensure_table_exists(), fetch_from_rdap(), get_cached_lookup(), get_connection(), lookup_domain(), parse_rdap_response(), store_lookup()

### Community 10 - "RDAP Domain Cache (B)"
Cohesion: 0.28
Nodes (9): domain_intel_cache (Postgres table), ensure_table_exists, fetch_from_rdap, get_cached_lookup, get_connection, lookup_domain, parse_rdap_response, store_lookup (+1 more)

### Community 11 - "Social Icon Sprite Assets"
Cohesion: 0.52
Nodes (7): Bluesky Icon Symbol, Discord Icon Symbol, Documentation Icon Symbol, GitHub Icon Symbol, Generic Social/Contacts Icon Symbol, Frontend Icon Sprite (icons.svg), X (Twitter) Icon Symbol

### Community 12 - "Frontend App Bootstrap"
Cohesion: 0.33
Nodes (6): App routes (/ and /report), index.html entry point (mounts #root, loads main.jsx), React root render (StrictMode+BrowserRouter+App), Frontend Vite+React template notes, UploadPage component, Vite dev/build config (React plugin)

### Community 13 - "Blockchain Setup Credentials"
Cohesion: 0.5
Nodes (4): Alchemy RPC endpoint, Private key leak rotation protocol, MetaMask throwaway wallet, Polygon Amoy testnet

### Community 16 - "Python Env Setup Docs"
Cohesion: 1.0
Nodes (2): Setup / virtualenv instructions, Backend dependency manifest

### Community 17 - "Pre-merged Phishing Corpora"
Cohesion: 1.0
Nodes (2): Kaggle combined phishing CSVs, MeAJOR corpus (Zenodo)

### Community 18 - "Hindi/Hinglish Labelling Protocol"
Cohesion: 1.0
Nodes (2): Hindi/Hinglish dataset building protocol, Dual-annotator labelling protocol with Cohen's kappa

### Community 19 - "Favicon & Frontend App"
Cohesion: 1.0
Nodes (2): Favicon Icon (favicon.svg), Frontend Application (React + Vite)

### Community 22 - "Report Printer Function"
Cohesion: 1.0
Nodes (1): print_report

### Community 23 - "Health Check Endpoint"
Cohesion: 1.0
Nodes (1): health endpoint

### Community 24 - "Domain Age Calculator"
Cohesion: 1.0
Nodes (1): domain_age_in_days

### Community 25 - "Malware Corpus Warning"
Cohesion: 1.0
Nodes (1): Corpus handling security warning

### Community 26 - "Nazario Phishing Corpus"
Cohesion: 1.0
Nodes (1): Nazario phishing corpus

### Community 27 - "SpamAssassin Ham Corpus"
Cohesion: 1.0
Nodes (1): SpamAssassin public corpus

### Community 28 - "Enron Email Dataset"
Cohesion: 1.0
Nodes (1): Enron email dataset

### Community 29 - "AI Ambiguity Scope Rule"
Cohesion: 1.0
Nodes (1): Rule 2: AI only for genuinely ambiguous language tasks

### Community 30 - "Hero Image Asset"
Cohesion: 1.0
Nodes (1): Hero Image (Abstract Layered Squircle Graphic)

### Community 31 - "Vite Default Logo"
Cohesion: 1.0
Nodes (1): Vite Logo (vite.svg)

## Ambiguous Edges - Review These
- `normalise_text` → `Rule 3: email body is untrusted attacker input`  [AMBIGUOUS]
  CLAUDE.md · relation: conceptually_related_to
- `Bluesky Icon Symbol` → `Generic Social/Contacts Icon Symbol`  [AMBIGUOUS]
  frontend/public/icons.svg · relation: conceptually_related_to

## Knowledge Gaps
- **56 isolated node(s):** `day_number`, `normalise_root_hex`, `get_domain`, `find_ips`, `is_public_ip` (+51 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **Thin community `Python Env Setup Docs`** (2 nodes): `Setup / virtualenv instructions`, `Backend dependency manifest`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Pre-merged Phishing Corpora`** (2 nodes): `Kaggle combined phishing CSVs`, `MeAJOR corpus (Zenodo)`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Hindi/Hinglish Labelling Protocol`** (2 nodes): `Hindi/Hinglish dataset building protocol`, `Dual-annotator labelling protocol with Cohen's kappa`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Favicon & Frontend App`** (2 nodes): `Favicon Icon (favicon.svg)`, `Frontend Application (React + Vite)`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Report Printer Function`** (1 nodes): `print_report`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Health Check Endpoint`** (1 nodes): `health endpoint`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Domain Age Calculator`** (1 nodes): `domain_age_in_days`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Malware Corpus Warning`** (1 nodes): `Corpus handling security warning`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Nazario Phishing Corpus`** (1 nodes): `Nazario phishing corpus`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `SpamAssassin Ham Corpus`** (1 nodes): `SpamAssassin public corpus`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Enron Email Dataset`** (1 nodes): `Enron email dataset`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `AI Ambiguity Scope Rule`** (1 nodes): `Rule 2: AI only for genuinely ambiguous language tasks`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Hero Image Asset`** (1 nodes): `Hero Image (Abstract Layered Squircle Graphic)`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Vite Default Logo`** (1 nodes): `Vite Logo (vite.svg)`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **What is the exact relationship between `normalise_text` and `Rule 3: email body is untrusted attacker input`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `Bluesky Icon Symbol` and `Generic Social/Contacts Icon Symbol`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **Why does `CLI usage examples` connect `Geolocation & Attribution Honesty` to `API Endpoints & Honesty Rules`, `Dataset Dedup Pipeline (A)`, `RDAP Domain Cache (B)`, `Blockchain Anchor Client (A)`?**
  _High betweenness centrality (0.136) - this node is a cross-community bridge._
- **Why does `analyze` connect `API Endpoints & Honesty Rules` to `Geolocation & Attribution Honesty`?**
  _High betweenness centrality (0.110) - this node is a cross-community bridge._
- **Why does `build` connect `Dataset Dedup Pipeline (A)` to `Geolocation & Attribution Honesty`?**
  _High betweenness centrality (0.069) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `analyze` (e.g. with `VerdictBanner` and `Rule 1: never use AI to extract facts`) actually correct?**
  _`analyze` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Are the 3 inferred relationships involving `submit_root` (e.g. with `day_number` and `Rule 6: never put email content on the blockchain`) actually correct?**
  _`submit_root` has 3 INFERRED edges - model-reasoned connections that need verification._