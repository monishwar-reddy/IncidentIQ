# IncidentIQ System Architecture

## High-Level Pipeline

IncidentIQ is structured as a deterministic-first, evidence-grounded triage pipeline:

1. **Module A — File Ingestion (`backend/app/ingestion/validator.py`)**
   - Accepts `.log`, `.txt`, `.json`, `.md`.
   - Validates extension, size limits, non-empty content, UTF-8/latin-1 decoding, and JSON/JSONL sanity.
   - Sanitizes filenames and assigns 1-based line numbers (`UntrustedLine`), never executing uploaded bytes.

2. **Module B — Log Preprocessing (`backend/app/log_analyzer/parser.py`)**
   - Parses plain-text, syslog, JSON, and JSONL logs.
   - Extracts timestamps, normalized severity levels, service names, exception types, multi-line stack traces, `request_id`, and `correlation_id`.
   - Deduplicates repeated errors via structural fingerprinting, detects 60-second volume spikes, builds cross-service correlation chains, and filters low-signal `INFO`/`DEBUG` noise while keeping surrounding error context.

3. **Module C — Deterministic Anomaly Detection (`backend/app/anomaly_detection/detector.py`)**
   - Applies explicit rule-based detectors (`db_connection_exhaustion`, `memory_issue`, `connection_failure`, `timeout`, `authentication_failure`, `dependency_failure`, `critical_error`, `repeated_exception`, `error_spike`) prior to LLM reasoning.

4. **Module D — Runbook Intelligence (`backend/app/rag/`)**
   - Splits Markdown runbooks by headings (`#`..`####`) preserving exact source text and line ranges (`chunker.py`).
   - Configurable `EmbeddingProvider` (`embeddings.py`) supporting lazy-loaded `SentenceTransformer` (`all-MiniLM-L6-v2`) and a deterministic zero-download `LocalFallbackEmbeddingProvider`.
   - Hybrid retrieval (`vector_store.py`) combining ChromaDB cosine similarity (`0.55`) and BM25-style keyword scoring (`0.45`).

5. **Module E & F — Multi-Hop Reasoning & Grounded Remediation (`backend/app/reasoning/analyzer.py`, `backend/app/remediation/verifier.py`)**
   - Feeds chronologically ordered evidence, correlation chains, deterministic anomalies, and retrieved runbook chunks to Gemini via `LLMProvider`.
   - Verifies every remediation `source_quote` verbatim against retrieved chunks; ungrounded steps are downgraded to `is_investigative_suggestion: true` rather than fabricating citations.
   - Enforces `requires_human_approval: true` on non-LOW risk or destructive actions.

6. **Module G — Strict JSON & Persistence (`backend/app/schemas/incident.py`, `backend/app/database/sqlite_store.py`)**
   - Validates output against Pydantic `IncidentReport` with bounded repair retries (`LLM_MAX_RETRIES`).
   - Persists runbook metadata, chunks, upload batches, and incident reports in SQLite.
