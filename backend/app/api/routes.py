"""REST API endpoints for IncidentIQ."""

from collections import OrderedDict
from pathlib import Path
import time
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from fastapi.responses import JSONResponse

from app.anomaly_detection.detector import detect_anomalies
from app.core.config import Settings, get_settings
from app.core.llm import LLMConfigurationError, LLMInvocationError, LLMProvider, get_llm_provider
from app.database.sqlite_store import SQLiteStore
from app.ingestion.validator import (
    ALLOWED_LOG_EXTENSIONS,
    ALLOWED_RUNBOOK_EXTENSIONS,
    IngestedDocument,
    IngestionError,
    validate_and_ingest_file,
)
from app.log_analyzer.parser import preprocess_logs
from app.rag.vector_store import RunbookKnowledgeBase
from app.reasoning.analyzer import build_rag_query, run_incident_analysis
from app.schemas.api import (
    AnalyzeIncidentRequest,
    DemoScenarioResponse,
    DemoScenarioRunbook,
    DemoScenarioSummary,
    HealthResponse,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentSummaryItem,
    LogUploadResponse,
    RunbookMeta,
    RunbookSearchRequest,
    RunbookSearchResponse,
    RunbookUploadResponse,
    UploadedLogFileMeta,
)
from app.schemas.incident import SecurityWarning

router = APIRouter(prefix="/api")

_store_instance: SQLiteStore | None = None
_kb_instance: RunbookKnowledgeBase | None = None
# In-memory bounded batch cache so uploaded log files are never persisted on ephemeral disk.
_IN_MEMORY_BATCHES: OrderedDict[str, tuple[float, list[IngestedDocument]]] = OrderedDict()
_BATCH_TTL_SECONDS = 1800
_DEMO_DATA_DIR = Path(__file__).resolve().parents[3] / "data"
_DEMO_SCENARIOS: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "database-cascade": (
        "Database connection-pool cascade",
        "Synthetic database, auth, and gateway failure logs with matching runbooks.",
        "cascade_db_auth_gateway.log",
        ("database-runbook.md", "auth-service-runbook.md", "api-gateway-runbook.md"),
    ),
    "memory-injection": (
        "Memory failure with prompt injection",
        "Synthetic OOM and gateway errors containing an untrusted injection attempt.",
        "adversarial_injection.log",
        ("api-gateway-runbook.md",),
    ),
    "malformed-jsonl": (
        "Dependency errors in mixed JSONL",
        "Synthetic cache failures, duplicate events, and a malformed JSONL line.",
        "mixed_events.jsonl",
        (),
    ),
}


def get_store() -> SQLiteStore:
    global _store_instance
    if _store_instance is None:
        _store_instance = SQLiteStore()
    return _store_instance


def get_kb(store: SQLiteStore = Depends(get_store)) -> RunbookKnowledgeBase:
    global _kb_instance
    if _kb_instance is None:
        _kb_instance = RunbookKnowledgeBase(store=store)
    return _kb_instance


def get_llm() -> LLMProvider:
    return get_llm_provider()


@router.get("/health", response_model=HealthResponse)
def health_check(
    settings: Settings = Depends(get_settings),
    store: SQLiteStore = Depends(get_store),
) -> HealthResponse:
    return HealthResponse(
        status="ok",
        version=settings.app_version,
        llm_provider=settings.llm_provider,
        llm_configured=bool(settings.gemini_api_key.strip()),
        embedding_provider=settings.embedding_provider,
        runbook_count=len(store.list_runbooks()),
        incident_count=len(store.list_incidents()),
    )


@router.get("/demo/scenarios", response_model=list[DemoScenarioSummary])
def list_demo_scenarios() -> list[DemoScenarioSummary]:
    return [
        DemoScenarioSummary(id=scenario_id, title=details[0], description=details[1])
        for scenario_id, details in _DEMO_SCENARIOS.items()
    ]


@router.get("/demo/scenarios/{scenario_id}", response_model=DemoScenarioResponse)
def get_demo_scenario(scenario_id: str) -> DemoScenarioResponse:
    details = _DEMO_SCENARIOS.get(scenario_id)
    if details is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo scenario not found.")

    title, description, log_filename, runbook_filenames = details
    return DemoScenarioResponse(
        id=scenario_id,
        title=title,
        description=description,
        log_filename=log_filename,
        logs=(_DEMO_DATA_DIR / "sample_logs" / log_filename).read_text(encoding="utf-8"),
        runbooks=[
            DemoScenarioRunbook(
                filename=filename,
                content=(_DEMO_DATA_DIR / "sample_runbooks" / filename).read_text(encoding="utf-8"),
            )
            for filename in runbook_filenames
        ],
    )


def _prune_expired_batches(max_batches: int) -> None:
    now = time.time()
    expired = [bid for bid, (ts, _) in _IN_MEMORY_BATCHES.items() if now - ts > _BATCH_TTL_SECONDS]
    for bid in expired:
        _IN_MEMORY_BATCHES.pop(bid, None)
    while len(_IN_MEMORY_BATCHES) > max_batches:
        _IN_MEMORY_BATCHES.popitem(last=False)


@router.post("/incidents/upload", response_model=LogUploadResponse)
async def upload_incident_logs(
    files: list[UploadFile] = File(...),
    settings: Settings = Depends(get_settings),
) -> LogUploadResponse:
    if not files:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No log files provided.")
    if len(files) > settings.max_files_per_incident:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum {settings.max_files_per_incident} files allowed per incident.",
        )

    batch_id = str(uuid.uuid4())
    ingested_meta: list[UploadedLogFileMeta] = []
    ingested_docs: list[IngestedDocument] = []
    all_warnings: list[SecurityWarning] = []
    total_lines = 0

    for up in files:
        raw_bytes = await up.read()
        try:
            doc = validate_and_ingest_file(
                filename=up.filename or "uploaded.log",
                raw_bytes=raw_bytes,
                allowed_extensions=ALLOWED_LOG_EXTENSIONS,
                max_size_bytes=settings.max_upload_bytes,
            )
        except IngestionError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        total_lines += len(doc.lines)
        all_warnings.extend(doc.security_warnings)
        ingested_meta.append(
            UploadedLogFileMeta(
                file_id=doc.file_id,
                filename=doc.filename,
                size_bytes=doc.size_bytes,
                line_count=len(doc.lines),
                security_warnings=doc.security_warnings,
            )
        )
        ingested_docs.append(doc)

    _IN_MEMORY_BATCHES[batch_id] = (time.time(), ingested_docs)
    _prune_expired_batches(settings.max_in_memory_batches)
    return LogUploadResponse(
        batch_id=batch_id,
        files=ingested_meta,
        total_lines=total_lines,
        security_warnings=all_warnings,
    )


@router.post("/runbooks/upload", response_model=RunbookUploadResponse)
async def upload_runbooks(
    files: list[UploadFile] = File(...),
    settings: Settings = Depends(get_settings),
    kb: RunbookKnowledgeBase = Depends(get_kb),
) -> RunbookUploadResponse:
    if not files:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No runbook files provided.")

    results: list[RunbookMeta] = []
    for up in files:
        raw_bytes = await up.read()
        try:
            doc = validate_and_ingest_file(
                filename=up.filename or "runbook.md",
                raw_bytes=raw_bytes,
                allowed_extensions=ALLOWED_RUNBOOK_EXTENSIONS,
                max_size_bytes=settings.max_upload_bytes,
            )
        except IngestionError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        meta = kb.index_runbook(doc)
        results.append(RunbookMeta(**meta))

    return RunbookUploadResponse(runbooks=results)


@router.get("/runbooks", response_model=list[RunbookMeta])
def list_runbooks(store: SQLiteStore = Depends(get_store)) -> list[RunbookMeta]:
    return [RunbookMeta(**r) for r in store.list_runbooks()]


@router.delete("/runbooks/{document_id}")
def delete_runbook(document_id: str, kb: RunbookKnowledgeBase = Depends(get_kb)) -> dict:
    deleted = kb.delete_runbook(document_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Runbook not found.")
    return {"deleted": True, "document_id": document_id}


@router.post("/runbooks/search", response_model=RunbookSearchResponse)
def search_runbooks(
    payload: RunbookSearchRequest,
    kb: RunbookKnowledgeBase = Depends(get_kb),
) -> RunbookSearchResponse:
    results = kb.search(payload.query, top_k=payload.top_k)
    return RunbookSearchResponse(query=payload.query, results=results)


@router.post("/incidents/analyze", response_model=IncidentDetailResponse)
def analyze_incident(
    payload: AnalyzeIncidentRequest,
    settings: Settings = Depends(get_settings),
    store: SQLiteStore = Depends(get_store),
    kb: RunbookKnowledgeBase = Depends(get_kb),
    llm: LLMProvider = Depends(get_llm),
) -> IncidentDetailResponse:
    docs: list[IngestedDocument] = []

    if payload.batch_id:
        _prune_expired_batches(settings.max_in_memory_batches)
        batch_entry = _IN_MEMORY_BATCHES.pop(payload.batch_id, None)
        if not batch_entry:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload batch not found or expired.")
        docs.extend(batch_entry[1])

    if payload.inline_logs and payload.inline_logs.strip():
        try:
            docs.append(
                validate_and_ingest_file(
                    filename="inline-logs.log",
                    raw_bytes=payload.inline_logs.encode("utf-8"),
                    allowed_extensions=ALLOWED_LOG_EXTENSIONS,
                    max_size_bytes=settings.max_upload_bytes,
                )
            )
        except IngestionError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if not docs:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either a valid batch_id from /api/incidents/upload or non-empty inline_logs.",
        )

    security_warnings: list[SecurityWarning] = []
    for d in docs:
        security_warnings.extend(d.security_warnings)

    summary = preprocess_logs(docs)
    anomalies = detect_anomalies(summary)

    retrieved_chunks = []
    if payload.use_runbooks:
        rag_query = build_rag_query(summary, anomalies)
        retrieved_chunks = kb.search(rag_query, top_k=payload.top_k_runbooks)

    incident_id = store.next_incident_id()
    try:
        report = run_incident_analysis(
            incident_id=incident_id,
            summary=summary,
            anomalies=anomalies,
            retrieved_chunks=retrieved_chunks,
            security_warnings=security_warnings,
            llm=llm,
            title_hint=payload.incident_title,
        )
    except LLMConfigurationError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except LLMInvocationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    relevant_logs_payload = [
        {
            "source_file": ev.source_file,
            "line_number": ev.line_number,
            "timestamp": ev.timestamp,
            "level": ev.level,
            "severity": ev.severity.value,
            "service": ev.service,
            "message": ev.message,
            "exception_type": ev.exception_type,
            "stack_trace": ev.stack_trace,
            "request_id": ev.request_id,
            "correlation_id": ev.correlation_id,
        }
        for ev in summary.relevant_events[:250]
    ]

    created_at = store.save_incident(
        incident_id=incident_id,
        report_dict=report.model_dump(mode="json"),
        source_files=[d.filename for d in docs],
        parsed_log_count=len(summary.parsed_events),
        filtered_noise_count=summary.filtered_noise_count,
        relevant_logs=relevant_logs_payload,
    )

    return IncidentDetailResponse(
        incident_id=incident_id,
        created_at=created_at,
        source_files=[d.filename for d in docs],
        parsed_log_count=len(summary.parsed_events),
        filtered_noise_count=summary.filtered_noise_count,
        relevant_logs=relevant_logs_payload,
        report=report,
    )


@router.get("/incidents", response_model=IncidentListResponse)
def list_incidents(store: SQLiteStore = Depends(get_store)) -> IncidentListResponse:
    rows = store.list_incidents()
    items = [IncidentSummaryItem(**r) for r in rows]

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    service_health: dict[str, int] = {}
    for item in items:
        severity_counts[item.severity.value] = severity_counts.get(item.severity.value, 0) + 1
        for svc in item.affected_services:
            service_health[svc] = service_health.get(svc, 0) + 1

    stats = {
        "total": len(items),
        "critical": severity_counts["CRITICAL"],
        "high": severity_counts["HIGH"],
        "medium": severity_counts["MEDIUM"],
        "low": severity_counts["LOW"],
        "unknown": severity_counts["UNKNOWN"],
        "severity_distribution": [
            {"severity": k, "count": v} for k, v in severity_counts.items() if v > 0
        ],
        "service_incidents": [
            {"service": k, "incidents": v}
            for k, v in sorted(service_health.items(), key=lambda kv: kv[1], reverse=True)
        ],
    }
    return IncidentListResponse(incidents=items, stats=stats)


@router.get("/incidents/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(incident_id: str, store: SQLiteStore = Depends(get_store)) -> IncidentDetailResponse:
    row = store.get_incident(incident_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident '{incident_id}' not found.")
    return IncidentDetailResponse(**row)


@router.get("/incidents/{incident_id}/report")
def get_incident_report_json(incident_id: str, store: SQLiteStore = Depends(get_store)) -> JSONResponse:
    row = store.get_incident(incident_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident '{incident_id}' not found.")
    return JSONResponse(content=row["report"])
