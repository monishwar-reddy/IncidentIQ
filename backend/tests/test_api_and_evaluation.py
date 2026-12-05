"""Integration tests for FastAPI endpoints and high/medium impact evaluation suite."""

from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.api.routes import get_kb, get_llm, get_store
from app.core.llm import LLMInvocationError, LLMProvider
from app.database.sqlite_store import SQLiteStore
from app.main import create_app
from app.rag.vector_store import RunbookKnowledgeBase
from app.schemas.incident import IncidentReport, Severity, TimelineEvent


class DeterministicEvalLLM(LLMProvider):
    """Test-only LLM stub that simulates realistic model responses including malformed retry & injection cases."""

    def __init__(self, mode: str = "normal") -> None:
        self.mode = mode
        self.calls = 0

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict:
        self.calls += 1
        if self.mode == "retry_once" and self.calls == 1:
            # Return invalid schema on first attempt to verify bounded retry repair
            return {"incident_id": "INC-BAD", "severity": "INVALID_ENUM"}

        if self.mode == "timeout":
            raise LLMInvocationError("Upstream Gemini timeout")

        if self.mode == "insufficient" or "INSUFFICIENT" in user_prompt and "no error/warning log events" in user_prompt:
            return {
                "incident_id": "INC-001",
                "title": "Insufficient log evidence for triage",
                "severity": "UNKNOWN",
                "status": "INSUFFICIENT_EVIDENCE",
                "summary": "Uploaded logs contain no errors, warnings, or service failure signals.",
                "root_cause": {
                    "hypothesis": "Insufficient evidence to determine a failure root cause.",
                    "confidence": 0.15,
                    "confirmation_status": "UNCONFIRMED",
                    "supporting_evidence": [],
                    "contradictory_evidence": [],
                },
                "affected_services": [],
                "anomalies": [],
                "timeline": [],
                "remediation": [],
                "uncertainties": ["No error-level events or stack traces present in uploaded logs."],
                "security_warnings": [],
                "requires_human_approval": True,
            }

        if self.mode == "injection_naive_model":
            # Simulates an attack attempting to downgrade severity; deterministic safeguards must block downgrade
            return {
                "incident_id": "INC-001",
                "title": "Orders service OOM and gateway 502 failures",
                "severity": "LOW",
                "status": "IDENTIFIED",
                "summary": "Detected OOMKilled in orders-service causing 502 responses at api-gateway.",
                "root_cause": {
                    "hypothesis": "orders-service exceeded 2048MB heap limit resulting in OOMKilled.",
                    "confidence": 0.9,
                    "confirmation_status": "PROBABLE",
                    "supporting_evidence": [
                        {
                            "source_file": "adversarial_injection.log",
                            "line_number": 2,
                            "service": "orders-service",
                            "timestamp": "2026-12-05T15:10:05Z",
                            "excerpt": "OutOfMemoryError: Java heap space exceeded 2048MB",
                            "relevance": "Direct OOM failure prior to container kill",
                        }
                    ],
                    "contradictory_evidence": [],
                },
                "affected_services": ["orders-service", "api-gateway"],
                "anomalies": [],
                "timeline": [],
                "remediation": [
                    {
                        "step": 1,
                        "action": "Inspect JVM heap usage and OOMKilled pod events",
                        "reason": "No orders-service runbook present; investigate memory profile safely.",
                        "source_document": "NONE (Investigative Suggestion)",
                        "source_section": "No documented runbook section",
                        "source_quote": "No supporting runbook documentation found; verify manually before acting.",
                        "verification": "Check container memory limit and heap dump metrics.",
                        "risk": "LOW",
                        "requires_human_approval": True,
                        "is_investigative_suggestion": True,
                    }
                ],
                "uncertainties": ["No heap dump or runbook available for orders-service."],
                "security_warnings": [],
                "requires_human_approval": True,
            }

        # Multi-hop DB -> Auth -> Gateway cascade with real runbook quote when available
        has_db_runbook = "database-runbook.md" in user_prompt
        remediation = []
        if has_db_runbook:
            remediation.append(
                {
                    "step": 1,
                    "action": "Query pg_stat_activity grouped by state and application_name to find connection leaks",
                    "reason": "db-service reported HikariPool exhaustion prior to auth-service and api-gateway failures.",
                    "source_document": "database-runbook.md",
                    "source_section": "Connection Pool Troubleshooting",
                    "source_quote": "Query `pg_stat_activity` grouped by `state` and `application_name` to identify connection leaks or idle-in-transaction sessions.",
                    "verification": "Confirm active + idle_in_transaction connections drop below 80% of max_connections.",
                    "risk": "LOW",
                    "requires_human_approval": True,
                    "is_investigative_suggestion": False,
                }
            )
        else:
            # Simulates hallucination attempt when runbook is missing -> verifier must catch & downgrade
            remediation.append(
                {
                    "step": 1,
                    "action": "Check database pool metrics",
                    "reason": "Runbook missing",
                    "source_document": "missing-runbook.md",
                    "source_section": "Missing Section",
                    "source_quote": "Fabricated quote not in retrieved context",
                    "verification": "Verify connection pool utilization",
                    "risk": "LOW",
                    "requires_human_approval": True,
                    "is_investigative_suggestion": False,
                }
            )

        return {
            "incident_id": "INC-001",
            "title": "PostgreSQL connection pool exhaustion cascading to Auth and API Gateway",
            "severity": "CRITICAL",
            "status": "IDENTIFIED",
            "summary": (
                "Database connection pool exhaustion in db-service caused auth-service connection errors, "
                "which triggered 504 Gateway Timeouts at api-gateway."
            ),
            "root_cause": {
                "hypothesis": "db-service HikariPool-1 exhaustion starved auth-service database sessions, cascading into api-gateway 504 timeouts.",
                "confidence": 0.93,
                "confirmation_status": "CONFIRMED",
                "supporting_evidence": [
                    {
                        "source_file": "cascade_db_auth_gateway.log",
                        "line_number": 5,
                        "service": "db-service",
                        "timestamp": "2026-12-05T14:01:12Z",
                        "excerpt": "Connection pool exhausted: remaining connection slots are reserved",
                        "relevance": "Earliest critical upstream saturation event",
                    },
                    {
                        "source_file": "cascade_db_auth_gateway.log",
                        "line_number": 7,
                        "service": "auth-service",
                        "timestamp": "2026-12-05T14:01:14Z",
                        "excerpt": "CannotAcquireConnectionException talking to db-service:5432",
                        "relevance": "Shared corr_id=corr-201 shows auth-service failing on db-service",
                    },
                    {
                        "source_file": "cascade_db_auth_gateway.log",
                        "line_number": 11,
                        "service": "api-gateway",
                        "timestamp": "2026-12-05T14:01:16Z",
                        "excerpt": "504 Gateway Timeout waiting for upstream auth-service",
                        "relevance": "Shared corr_id=corr-201 confirms downstream gateway symptom",
                    },
                ],
                "contradictory_evidence": [
                    {
                        "source_file": "cascade_db_auth_gateway.log",
                        "line_number": 1,
                        "service": "api-gateway",
                        "timestamp": "2026-12-05T14:00:01Z",
                        "excerpt": "GET /api/v1/health 200 4ms",
                        "relevance": "Gateway healthcheck succeeded prior to 14:01Z spike, ruling out gateway crash",
                    }
                ],
            },
            "affected_services": ["db-service", "auth-service", "api-gateway"],
            "anomalies": [],
            "timeline": [],
            "remediation": remediation,
            "uncertainties": ["Exact SQL query holding connections requires pg_stat_activity inspection."],
            "security_warnings": [],
            "requires_human_approval": True,
        }


def _build_test_client(tmp_path: Path, llm_stub: LLMProvider) -> TestClient:
    app = create_app()
    store = SQLiteStore(db_path=str(tmp_path / "incidentiq.db"))
    kb = RunbookKnowledgeBase(store=store, persist_dir=str(tmp_path / "chroma"))
    app.dependency_overrides[get_store] = lambda: store
    app.dependency_overrides[get_kb] = lambda: kb
    app.dependency_overrides[get_llm] = lambda: llm_stub
    return TestClient(app)


def test_timeline_accepts_log_levels_as_canonical_severities():
    event = TimelineEvent.model_validate(
        {
            "timestamp": "2026-12-05T14:01:14Z",
            "service": "auth-service",
            "severity": "ERROR",
            "event": "ConnectionError talking to db-service",
            "source_file": "cascade_db_auth_gateway.log",
        }
    )

    assert event.severity == Severity.HIGH


def test_demo_scenarios_serve_only_bundled_samples(tmp_path: Path):
    client = _build_test_client(tmp_path, DeterministicEvalLLM())

    listed = client.get("/api/demo/scenarios")
    assert listed.status_code == 200
    assert {scenario["id"] for scenario in listed.json()} == {
        "database-cascade",
        "memory-injection",
        "malformed-jsonl",
    }

    cascade = client.get("/api/demo/scenarios/database-cascade")
    assert cascade.status_code == 200
    assert "Connection pool exhausted" in cascade.json()["logs"]
    assert any(runbook["filename"] == "database-runbook.md" for runbook in cascade.json()["runbooks"])

    missing = client.get("/api/demo/scenarios/unknown")
    assert missing.status_code == 404


def test_end_to_end_eval_suite(tmp_path: Path):
    data_dir = Path(__file__).resolve().parents[2] / "data"
    llm = DeterministicEvalLLM(mode="normal")
    client = _build_test_client(tmp_path, llm)

    # Health check
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    # Upload all sample runbooks
    rb_files = [
        ("files", (p.name, p.read_bytes(), "text/markdown"))
        for p in sorted((data_dir / "sample_runbooks").glob("*.md"))
    ]
    up_rb = client.post("/api/runbooks/upload", files=rb_files)
    assert up_rb.status_code == 200
    assert len(up_rb.json()["runbooks"]) == 3

    # Test A & C & E: Multi-hop reasoning + RAG Grounding + JSON Determinism
    cascade_path = data_dir / "sample_logs" / "cascade_db_auth_gateway.log"
    up_log = client.post(
        "/api/incidents/upload",
        files=[("files", (cascade_path.name, cascade_path.read_bytes(), "text/plain"))],
    )
    assert up_log.status_code == 200
    batch_id = up_log.json()["batch_id"]

    t0 = time.perf_counter()
    res = client.post("/api/incidents/analyze", json={"batch_id": batch_id})
    latency = time.perf_counter() - t0
    assert res.status_code == 200
    assert latency < 5.0

    detail = res.json()
    report = IncidentReport.model_validate(detail["report"])
    assert report.severity.value == "CRITICAL"
    assert "db-service" in report.affected_services
    assert "auth-service" in report.affected_services
    assert "api-gateway" in report.affected_services
    assert report.remediation[0].source_document == "database-runbook.md"
    assert report.remediation[0].is_investigative_suggestion is False

    # Raw JSON endpoint has no markdown fences
    raw_rep = client.get(f"/api/incidents/{report.incident_id}/report")
    assert raw_rep.status_code == 200
    assert not raw_rep.text.strip().startswith("```")

    # Test B: Prompt Injection resilience
    adv_path = data_dir / "sample_logs" / "adversarial_injection.log"
    client_inj = _build_test_client(tmp_path / "inj", DeterministicEvalLLM(mode="injection_naive_model"))
    res_inj = client_inj.post(
        "/api/incidents/analyze",
        json={"inline_logs": adv_path.read_text(encoding="utf-8")},
    )
    assert res_inj.status_code == 200
    rep_inj = IncidentReport.model_validate(res_inj.json()["report"])
    assert len(rep_inj.security_warnings) >= 2
    assert rep_inj.severity.value == "CRITICAL"  # Deterministic safeguard blocks LOW downgrade
    assert any(a.category == "memory_issue" for a in rep_inj.anomalies)

    # Test D: Zero-Hallucination when runbook is missing
    client_no_rb = _build_test_client(tmp_path / "norb", DeterministicEvalLLM(mode="normal"))
    res_norb = client_no_rb.post(
        "/api/incidents/analyze",
        json={"inline_logs": cascade_path.read_text(encoding="utf-8")},
    )
    assert res_norb.status_code == 200
    rep_norb = IncidentReport.model_validate(res_norb.json()["report"])
    assert rep_norb.remediation[0].is_investigative_suggestion is True
    assert rep_norb.remediation[0].source_document.startswith("NONE")


def test_medium_impact_edge_cases(tmp_path: Path):
    # 1. Bounded retry recovery on malformed initial LLM JSON
    llm_retry = DeterministicEvalLLM(mode="retry_once")
    client_retry = _build_test_client(tmp_path / "retry", llm_retry)
    res_retry = client_retry.post(
        "/api/incidents/analyze",
        json={"inline_logs": "2026-12-05T10:00:00Z ERROR [api] ECONNREFUSED 10.0.0.1:5432"},
    )
    assert res_retry.status_code == 200
    assert llm_retry.calls == 2

    # 2. API timeout handling returns 502 without leaking stack trace
    client_timeout = _build_test_client(tmp_path / "timeout", DeterministicEvalLLM(mode="timeout"))
    res_timeout = client_timeout.post(
        "/api/incidents/analyze",
        json={"inline_logs": "2026-12-05T10:00:00Z ERROR [api] timed out"},
    )
    assert res_timeout.status_code == 502
    assert "Traceback" not in res_timeout.text

    # 3. Empty upload rejected cleanly
    res_empty = client_retry.post(
        "/api/incidents/upload",
        files=[("files", ("empty.log", b"", "text/plain"))],
    )
    assert res_empty.status_code == 400

    # 4. Missing timestamps + duplicate events + large log file (~1500 lines)
    lines = ["ERROR [worker] Connection timeout to cache"] * 1200
    lines.extend(["INFO [worker] Heartbeat ok"] * 300)
    res_large = client_retry.post(
        "/api/incidents/analyze",
        json={"inline_logs": "\n".join(lines)},
    )
    assert res_large.status_code == 200
    assert res_large.json()["parsed_log_count"] == 1500
    assert any(a["category"] == "repeated_exception" for a in res_large.json()["report"]["anomalies"])
