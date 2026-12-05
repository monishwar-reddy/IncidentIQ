"""Unit tests for Markdown runbook chunking, ChromaDB hybrid RAG, and citation verification."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database.sqlite_store import SQLiteStore
from app.ingestion.validator import ALLOWED_RUNBOOK_EXTENSIONS, validate_and_ingest_file
from app.rag.vector_store import RunbookKnowledgeBase
from app.remediation.verifier import verify_and_ground_remediation
from app.schemas.incident import RemediationStep, RiskLevel


def test_runbook_indexing_search_and_delete(tmp_path: Path):
    store = SQLiteStore(db_path=str(tmp_path / "test.db"))
    kb = RunbookKnowledgeBase(store=store, persist_dir=str(tmp_path / "chroma"))

    rb_bytes = (
        "# Database Operations Runbook\n\n"
        "## Connection Pool Troubleshooting\n\n"
        "Query pg_stat_activity grouped by state and application_name to identify connection leaks.\n"
        "Verify max_connections matches sum of service pool limits.\n\n"
        "## Backup Verification\n\n"
        "Check nightly snapshot status in backup logs.\n"
    ).encode("utf-8")

    doc = validate_and_ingest_file("database-runbook.md", rb_bytes, ALLOWED_RUNBOOK_EXTENSIONS)
    meta = kb.index_runbook(doc)
    assert meta["section_count"] == 3
    assert meta["indexing_status"] == "INDEXED"

    results = kb.search("HikariPool connection pool exhausted max_connections", top_k=3)
    assert len(results) >= 1
    assert results[0].document_name == "database-runbook.md"
    assert results[0].section_heading == "Connection Pool Troubleshooting"
    assert "pg_stat_activity" in results[0].content

    assert kb.delete_runbook(meta["document_id"]) is True
    assert store.list_runbooks() == []


def test_citation_verifier_grounds_real_quotes_and_rejects_fabrications(tmp_path: Path):
    store = SQLiteStore(db_path=str(tmp_path / "test.db"))
    kb = RunbookKnowledgeBase(store=store, persist_dir=str(tmp_path / "chroma"))

    rb_bytes = (
        "# Database Runbook\n\n"
        "## Connection Pool Troubleshooting\n\n"
        "Query pg_stat_activity grouped by state to identify connection leaks.\n"
    ).encode("utf-8")
    doc = validate_and_ingest_file("database-runbook.md", rb_bytes, ALLOWED_RUNBOOK_EXTENSIONS)
    kb.index_runbook(doc)
    retrieved = kb.search("connection leaks pg_stat_activity", top_k=2)

    valid_step = RemediationStep(
        step=1,
        action="Inspect active sessions using pg_stat_activity",
        reason="Identify leaked connections",
        source_document="database-runbook.md",
        source_section="Connection Pool Troubleshooting",
        source_quote="Query pg_stat_activity grouped by state to identify connection leaks.",
        verification="Verify active connections drop below 80%",
        risk=RiskLevel.LOW,
        requires_human_approval=False,
    )
    fabricated_step = RemediationStep(
        step=2,
        action="Restart primary database cluster immediately",
        reason="Hallucinated recovery",
        source_document="nonexistent-runbook.md",
        source_section="Fake Section",
        source_quote="sudo systemctl restart postgresql --force",
        verification="Check uptime",
        risk=RiskLevel.HIGH,
        requires_human_approval=False,
    )

    verified, notes = verify_and_ground_remediation([valid_step, fabricated_step], retrieved)
    assert verified[0].is_investigative_suggestion is False
    assert verified[0].source_document == "database-runbook.md"

    # Fabricated citation must be downgraded and destructive action must enforce human approval
    assert verified[1].is_investigative_suggestion is True
    assert verified[1].source_document.startswith("NONE")
    assert verified[1].requires_human_approval is True
    assert len(notes) >= 1
