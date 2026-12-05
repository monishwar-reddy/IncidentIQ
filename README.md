# IncidentIQ — AI Incident Triage Engine

**Challenge Vertical:** AI Incident Triage Engine (PromptWars)

## 1. Problem Statement
During production incidents, Site Reliability Engineers (SREs), DevOps teams, and production support engineers face thousands of noisy log lines, unrelated warnings, multi-line stack traces, and cascading failures across distributed microservices. Manually correlating timestamps across services, locating the relevant runbook sections, and ruling out symptoms wastes critical Mean Time to Resolution (MTTR).

## 2. Project Overview
**IncidentIQ** is a focused, evidence-grounded AI incident investigation assistant—not a generic chatbot. It ingests raw production logs (`.log`, `.txt`, `.json`) and Markdown troubleshooting runbooks (`.md`), filters low-signal noise without discarding failure evidence, applies deterministic anomaly detection, retrieves verbatim runbook sections via hybrid RAG (ChromaDB + keyword scoring), performs multi-hop root cause analysis via Google Gemini, verifies every citation against real source text, and outputs strictly validated Pydantic JSON reports alongside an enterprise dark-first React dashboard.

## 3. Industry Relevance
* Reduces manual log correlation across API gateways, authentication services, and data tiers.
* Prevents AI hallucinations in high-stakes incident response by verifying every runbook quote verbatim and flagging missing documentation as investigative suggestions.
* Protects SRE workflows against adversarial prompt injections embedded inside untrusted application logs or third-party runbooks.

## 4. Key Features
* **Multi-format Log Preprocessing:** Parses plain text, syslog, JSON, and JSONL logs; attaches multi-line stack traces; extracts request/correlation IDs; groups repeated errors; detects 60-second error spikes.
* **Deterministic-First Anomaly Detection:** Rule-based and threshold-based detection for DB connection pool exhaustion, OOM/memory issues, timeouts, connection failures, auth failures, dependency failures, repeated exceptions, and spikes.
* **Hybrid Runbook RAG:** Heading-aware Markdown chunking preserving exact source lines, stored in ChromaDB with lazy-loaded SentenceTransformers (`all-MiniLM-L6-v2`) or a zero-download deterministic local embedding fallback, combined with BM25-style keyword scoring.
* **Multi-Hop Root Cause Reasoning:** Evaluates chronological service cascades, supporting vs. contradictory evidence, missing information (`INSUFFICIENT_EVIDENCE`), and calibrated confidence scores.
* **Zero-Hallucination Citation Verifier:** Checks every remediation `source_quote` verbatim against retrieved chunks and enforces `requires_human_approval` on risky or destructive operations.
* **Adversarial Prompt Injection Resilience:** Multi-layer injection detection (Unicode normalization, invisible-character detection, instruction-override/breakout regexes, Base64 decoding), nonce-guarded untrusted data isolation, and deterministic safeguard merging.
* **Strict Pydantic JSON Contract:** Bounded repair retries and fixed schema validation with zero Markdown fences in API responses.

## 5. System Architecture
See [docs/architecture.md](docs/architecture.md) for the module-by-module diagram and data flow:
* `backend/app/ingestion/` — File validation & line preservation
* `backend/app/log_analyzer/` — Multi-format parsing, noise filtering, spike & correlation detection
* `backend/app/anomaly_detection/` — Deterministic anomaly detectors
* `backend/app/rag/` — Markdown section chunker, configurable embeddings, ChromaDB + keyword hybrid search
* `backend/app/reasoning/` — Multi-hop RCA prompt pipeline + strict Pydantic validation + bounded retries
* `backend/app/remediation/` — Citation verifier & human-approval policy enforcement
* `backend/app/core/security.py` — Prompt-injection scanner & randomized boundary isolation
* `backend/app/database/` — SQLite persistence for incidents, runbooks, chunks, and upload batches
* `frontend/` — 7-page React + TypeScript + Tailwind CSS + Recharts + Lucide dashboard

## 6. Technology Stack
* **Frontend:** React, Vite, TypeScript, Tailwind CSS, Lucide icons, Recharts
* **Backend:** Python 3.12, FastAPI, Pydantic v2, Uvicorn
* **AI & RAG:** Google Gemini API (`google-genai`), ChromaDB, SentenceTransformers (lazy-loaded with deterministic local fallback)
* **Storage:** SQLite + ChromaDB persistent runtime store
* **Testing:** Pytest, FastAPI `TestClient`

## 7. Workflow Explanation
1. **Upload Runbooks (`.md`)**: Split by headings, scanned for prompt injections, embedded, and indexed in ChromaDB + SQLite.
2. **Upload or Paste Logs (`.log`, `.txt`, `.json`)**: Validated for extension, size, encoding, and structure while preserving exact filenames and line numbers.
3. **Preprocess & Detect Anomalies**: Noise is filtered while retaining ±1 context lines; correlation chains, spikes, and deterministic anomalies are extracted.
4. **Hybrid RAG Retrieval**: Queries ChromaDB + keyword index using detected services, anomalies, and exception types.
5. **Multi-Hop Reasoning & Validation**: Gemini generates structured JSON inside strict schema bounds; the citation verifier checks quotes verbatim and merges deterministic security/anomaly safeguards.
6. **Review in Dashboard**: Inspect root cause, timeline, evidence, grounded remediation checklist, and validated JSON report.

## 8. RAG Implementation
* **Chunking:** `backend/app/rag/chunker.py` splits Markdown by `#`–`####` headings and records `document_name`, `section_heading`, `source_location` (`file:Lstart-Lend`), and exact original text.
* **Embeddings:** `EMBEDDING_PROVIDER=local_fallback` uses a deterministic 384-dim feature-hashing + trigram embedder with zero model download; `EMBEDDING_PROVIDER=sentence_transformers` lazily loads `all-MiniLM-L6-v2` on first query.
* **Hybrid Scoring:** `0.55 * semantic_similarity + 0.45 * keyword_bm25` so exact error codes/SQL identifiers and semantic phrasing both rank accurately.

## 9. Multi-Hop Reasoning
Rather than assuming the first error in a file is the root cause, IncidentIQ orders relevant events chronologically, groups cross-service events by `correlation_id`/`request_id`, and prompts the model to trace causal dependencies (e.g., DB pool saturation → Auth connection error → API Gateway 504 timeout) while evaluating both supporting and contradictory evidence.

## 10. Security & Prompt Injection Protection
Detailed in [docs/security.md](docs/security.md):
* Scans uploaded logs and runbooks for instruction overrides, verdict manipulation, role hijacking, XML/delimiter breakouts, invisible Unicode obfuscation, and Base64-encoded payloads.
* Wraps untrusted content in nonce-tagged `<untrusted_logs>` and `<untrusted_runbooks>` blocks.
* Preserves legitimate failure lines adjacent to injections and prevents injections from suppressing deterministic anomalies or downgrading `CRITICAL`/`HIGH` severity.
* Never executes uploaded content or remediation commands.

## 11. JSON Schema
Every analysis returns a strict `IncidentReport` JSON payload matching:
* `incident_id`, `title`, `severity` (`CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN`), `status` (`INVESTIGATING|IDENTIFIED|INSUFFICIENT_EVIDENCE`), `summary`
* `root_cause` (`hypothesis`, `confidence` in `[0,1]`, `confirmation_status` `CONFIRMED|PROBABLE|UNCONFIRMED`, `supporting_evidence`, `contradictory_evidence`)
* `affected_services`, `anomalies`, `timeline`, `remediation`, `uncertainties`, `security_warnings`, `requires_human_approval`

## 12. Installation Instructions

### Backend Setup
```powershell
cd backend
python -m venv .venv   # or: uv venv .venv --python 3.12
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Optional: if using EMBEDDING_PROVIDER=sentence_transformers
# pip install -r requirements-ml.txt
```

### Frontend Setup
```powershell
cd frontend
npm install
```

## 13. Environment Variable Setup
Copy `.env.example` to `.env` in the repository root and set your Gemini API key:
```ini
LLM_PROVIDER=gemini
GEMINI_API_KEY=your_google_gemini_api_key_here
GEMINI_MODEL=gemini-2.5-flash
EMBEDDING_PROVIDER=local_fallback
```

## 14. Backend Execution
From the repository root (or `backend/` with `PYTHONPATH` set):
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

## 15. Frontend Execution
```powershell
cd frontend
npm run dev
```
Open `http://localhost:5173` (Vite proxies `/api/*` requests to `http://127.0.0.1:8000`).

## 16. Testing Instructions
Run the backend automated test suite and evaluation harness:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe tests\run_eval_metrics.py
```
Build and typecheck the frontend:
```powershell
cd frontend
npm run build
```

## 17. Sample Input Files & Expected Output
Synthetic sample datasets are provided in `data/sample_logs/` and `data/sample_runbooks/`:
* `data/sample_logs/cascade_db_auth_gateway.log` — 3-service failure cascade (`db-service` → `auth-service` → `api-gateway`).
* `data/sample_logs/adversarial_injection.log` — OOM/502 failure containing an embedded prompt-injection attempt.
* `data/sample_logs/mixed_events.jsonl` — JSONL logs with duplicate events and a malformed JSON entry.
* `data/sample_runbooks/*.md` — Database, Auth Service, and API Gateway troubleshooting runbooks.

Expected output is a strictly validated `IncidentReport` JSON document identifying the upstream cause (`db-service` pool exhaustion), citing exact quotations from `database-runbook.md`, flagging any injection attempts in `security_warnings`, and marking `requires_human_approval: true`.

## 18. Assumptions & Limitations
* **API Key Required for Live AI Reasoning:** Live multi-hop diagnosis requires a valid `GEMINI_API_KEY`. Unit/evaluation tests use a deterministic stub LLM harness (`DeterministicEvalLLM`) to verify pipeline behavior offline without fabricating live model accuracy.
* **Rule-Based Anomaly Detection:** Deterministic anomaly detection uses explicit pattern, repetition, and 60-second window thresholds rather than statistical ML anomaly models.
* **Single-Node Local Storage:** SQLite and local ChromaDB persistence are designed for local/single-instance evaluation rather than multi-region distributed deployment.
* **No Automatic Remediation Execution:** IncidentIQ recommends human-reviewed actions only and intentionally never executes shell or infrastructure commands.

## 19. Future Improvements
* Live OpenTelemetry / Loki / CloudWatch log stream connectors.
* Automated live-Gemini benchmark sweep across larger incident corpora once API quota is attached.
* Role-based approval workflows for executing vetted runbook actions via external change-management systems.
