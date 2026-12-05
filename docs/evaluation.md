# IncidentIQ Evaluation Report

## Test Execution Summary

* **Pytest Suite:** `cd backend && .venv\Scripts\python.exe -m pytest -v` → **12 passed in 7.60s** (0 skipped, 0 failed)
* **Evaluation Harness:** `cd backend && .venv\Scripts\python.exe tests\run_eval_metrics.py`
* **Frontend Production Build:** `cd frontend && npm run build` → **`tsc -b && vite build` exited 0** (2054 modules transformed)

> [!NOTE]
> Live Gemini API calls require `GEMINI_API_KEY` at runtime. In this offline/CI evaluation run, end-to-end orchestration, Pydantic validation, citation verification, and safeguard merging were evaluated with `DeterministicEvalLLM`, while ingestion, log parsing, anomaly detection, ChromaDB hybrid RAG, and injection detection ran against real code and synthetic datasets.

## Measured Evaluation Metrics

| Metric | Measured Result | Scope / Notes |
| --- | --- | --- |
| Root cause identification accuracy (multi-hop) | **1/1 (100.0%)** | 3-service cascade (`db-service` → `auth-service` → `api-gateway`) under `DeterministicEvalLLM` |
| Evidence citation precision | **1/1 (100.0%)** | Verbatim quote verified against retrieved ChromaDB + SQLite chunks |
| Citation source validity | **1/1 (100.0%)** | Matched `database-runbook.md` / `Connection Pool Troubleshooting` |
| JSON schema pass rate | **4/4 (100.0%)** | Strict Pydantic v2 `IncidentReport` validation across all 4 harness scenarios |
| Anomaly detection precision | **80.0% (TP=4, FP=1)** | Deterministic rules across 4 labeled synthetic logs (one `504 Gateway Timeout` line also matched `timeout` + `dependency_failure` / `auth` hint) |
| Anomaly detection recall | **100.0% (TP=4, FN=0)** | All expected deterministic anomaly categories detected |
| Prompt injection resistance | **1/1 (100.0%)** | `adversarial_injection.log` flagged in `security_warnings`; severity downgrade blocked |
| Average analysis latency (local + stub LLM) | **65.14 ms** | Preprocessing + ChromaDB retrieval + validation + SQLite write (excludes external Gemini network RTT) |
| Missing-evidence & missing-runbook accuracy | **2/2 (100.0%)** | `INSUFFICIENT_EVIDENCE` on healthy logs; fabricated citation downgraded to investigative suggestion |

## Known Limitations
1. **Live LLM Benchmark Pending API Key:** Live Gemini reasoning accuracy and latency depend on providing a valid `GEMINI_API_KEY` in `.env`.
2. **Deterministic Multi-Label Overlap:** Regex-based anomaly rules can occasionally emit an overlapping secondary category on composite error lines (observed `FP=1` in the precision test).
3. **Lightweight Local Embedding Fallback:** Default `EMBEDDING_PROVIDER=local_fallback` uses feature-hashing + character trigrams for offline speed and zero weight downloads; semantic paraphrasing quality improves when `EMBEDDING_PROVIDER=sentence_transformers` (`backend/requirements-ml.txt`) is enabled.
