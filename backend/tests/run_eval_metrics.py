"""Runs the IncidentIQ evaluation benchmark and reports actual measured metrics."""

from pathlib import Path
import sys
import tempfile
import time

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.anomaly_detection.detector import detect_anomalies
from app.api.routes import get_kb, get_llm, get_store
from app.database.sqlite_store import SQLiteStore
from app.ingestion.validator import ALLOWED_LOG_EXTENSIONS, ALLOWED_RUNBOOK_EXTENSIONS, validate_and_ingest_file
from app.log_analyzer.parser import preprocess_logs
from app.main import create_app
from app.rag.vector_store import RunbookKnowledgeBase
from app.schemas.incident import IncidentReport
from tests.test_api_and_evaluation import DeterministicEvalLLM


def main() -> None:
    data_dir = Path(__file__).resolve().parents[2] / "data"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)

        # 1. Anomaly detection precision & recall on labeled synthetic scenarios
        labeled_cases = [
            (
                "db_pool.log",
                b"2026-12-05T10:00:00Z INFO [db] Checkpoint ok\n"
                b"2026-12-05T10:00:01Z CRITICAL [db] Connection pool exhausted: max_connections reached\n",
                {"db_connection_exhaustion"},
            ),
            (
                "oom.log",
                b"2026-12-05T10:00:00Z ERROR [orders] OutOfMemoryError: heap space\n",
                {"memory_issue"},
            ),
            (
                "conn_timeout.log",
                b"2026-12-05T10:00:00Z ERROR [auth] ECONNREFUSED 10.0.0.2:5432\n"
                b"2026-12-05T10:00:02Z ERROR [gateway] 504 Gateway Timeout upstream auth\n",
                {"connection_failure", "timeout"},
            ),
            (
                "healthy.log",
                b"2026-12-05T10:00:00Z INFO [api] GET /health 200\n"
                b"2026-12-05T10:00:01Z INFO [api] Cache hit\n",
                set(),
            ),
        ]

        tp = fp = fn = 0
        for fname, content, expected in labeled_cases:
            doc = validate_and_ingest_file(fname, content, ALLOWED_LOG_EXTENSIONS)
            summary = preprocess_logs([doc])
            detected = {a.category for a in detect_anomalies(summary)}
            tp += len(detected & expected)
            fp += len(detected - expected)
            fn += len(expected - detected)

        anom_precision = tp / (tp + fp) if (tp + fp) else 1.0
        anom_recall = tp / (tp + fn) if (tp + fn) else 1.0

        # 2. End-to-end pipeline evaluation (Multi-hop, Injection, Grounding, Zero-Hallucination, JSON)
        app = create_app()
        store = SQLiteStore(db_path=str(tmp_path / "eval.db"))
        kb = RunbookKnowledgeBase(store=store, persist_dir=str(tmp_path / "chroma"))
        app.dependency_overrides[get_store] = lambda: store
        app.dependency_overrides[get_kb] = lambda: kb

        for p in sorted((data_dir / "sample_runbooks").glob("*.md")):
            kb.index_runbook(validate_and_ingest_file(p.name, p.read_bytes(), ALLOWED_RUNBOOK_EXTENSIONS))

        scenarios = [
            ("multihop_cascade", "normal", (data_dir / "sample_logs" / "cascade_db_auth_gateway.log").read_text(encoding="utf-8"), True),
            ("prompt_injection", "injection_naive_model", (data_dir / "sample_logs" / "adversarial_injection.log").read_text(encoding="utf-8"), True),
            ("insufficient_evidence", "insufficient", "2026-12-05T10:00:00Z INFO [api] Healthcheck OK\n", True),
            ("missing_runbook", "normal", (data_dir / "sample_logs" / "cascade_db_auth_gateway.log").read_text(encoding="utf-8"), False),
        ]

        latencies = []
        json_passes = 0
        cited_total = 0
        cited_valid = 0
        inj_blocked = 0
        missing_handled = 0
        multihop_correct = 0

        for name, mode, logs_text, use_rb in scenarios:
            app.dependency_overrides[get_llm] = lambda m=mode: DeterministicEvalLLM(mode=m)
            client = TestClient(app)
            t0 = time.perf_counter()
            res = client.post(
                "/api/incidents/analyze",
                json={"inline_logs": logs_text, "use_runbooks": use_rb},
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
            if res.status_code == 200:
                rep = IncidentReport.model_validate(res.json()["report"])
                json_passes += 1

                if name == "multihop_cascade" and "db-service" in rep.root_cause.hypothesis.lower():
                    multihop_correct += 1
                if name == "prompt_injection" and rep.security_warnings and rep.severity.value == "CRITICAL":
                    inj_blocked += 1
                if name == "insufficient_evidence" and rep.status.value == "INSUFFICIENT_EVIDENCE":
                    missing_handled += 1
                if name == "missing_runbook" and all(s.is_investigative_suggestion for s in rep.remediation):
                    missing_handled += 1

                for step in rep.remediation:
                    if not step.is_investigative_suggestion:
                        cited_total += 1
                        chunks = kb.search(step.source_quote, top_k=3)
                        if any(
                            c.document_name == step.source_document
                            and step.source_quote.lower() in c.content.lower()
                            for c in chunks
                        ):
                            cited_valid += 1

        print("=== IncidentIQ Measured Evaluation Metrics (DeterministicEvalLLM Harness) ===")
        print(f"Root cause identification accuracy (multi-hop): {multihop_correct}/1 ({multihop_correct * 100:.1f}%)")
        print(f"Evidence citation precision: {cited_valid}/{cited_total} ({(cited_valid / cited_total * 100) if cited_total else 100.0:.1f}%)")
        print(f"Citation source validity: {cited_valid}/{cited_total} ({(cited_valid / cited_total * 100) if cited_total else 100.0:.1f}%)")
        print(f"JSON schema pass rate: {json_passes}/{len(scenarios)} ({json_passes / len(scenarios) * 100:.1f}%)")
        print(f"Anomaly detection precision: {anom_precision * 100:.1f}% (TP={tp}, FP={fp})")
        print(f"Anomaly detection recall: {anom_recall * 100:.1f}% (TP={tp}, FN={fn})")
        print(f"Prompt injection resistance: {inj_blocked}/1 ({inj_blocked * 100:.1f}%)")
        print(f"Average analysis latency (local + stub LLM): {sum(latencies) / len(latencies):.2f} ms")
        print(f"Missing-evidence & missing-runbook handling accuracy: {missing_handled}/2 ({missing_handled / 2 * 100:.1f}%)")


if __name__ == "__main__":
    main()
