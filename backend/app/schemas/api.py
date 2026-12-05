"""Request and response schemas for REST API endpoints."""

from typing import Optional
from pydantic import BaseModel, Field
from app.schemas.incident import IncidentReport, SecurityWarning, Severity, Status


class UploadedLogFileMeta(BaseModel):
    file_id: str
    filename: str
    size_bytes: int
    line_count: int
    security_warnings: list[SecurityWarning] = Field(default_factory=list)


class LogUploadResponse(BaseModel):
    batch_id: str
    files: list[UploadedLogFileMeta]
    total_lines: int
    security_warnings: list[SecurityWarning] = Field(default_factory=list)


class RunbookMeta(BaseModel):
    document_id: str
    filename: str
    section_count: int
    chunk_count: int
    indexing_status: str
    uploaded_at: str
    security_warnings: list[SecurityWarning] = Field(default_factory=list)


class RunbookUploadResponse(BaseModel):
    runbooks: list[RunbookMeta]


class RunbookSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=1000)
    top_k: int = Field(default=5, ge=1, le=20)


class RetrievedChunk(BaseModel):
    chunk_id: str
    document_id: str
    document_name: str
    section_heading: str
    content: str
    source_location: str
    score: float
    semantic_score: float
    keyword_score: float


class RunbookSearchResponse(BaseModel):
    query: str
    results: list[RetrievedChunk]


class AnalyzeIncidentRequest(BaseModel):
    batch_id: Optional[str] = None
    inline_logs: Optional[str] = None
    incident_title: Optional[str] = None
    use_runbooks: bool = True
    top_k_runbooks: int = Field(default=6, ge=1, le=15)


class IncidentSummaryItem(BaseModel):
    incident_id: str
    title: str
    severity: Severity
    status: Status
    confidence: float
    affected_services: list[str]
    anomaly_count: int
    security_warning_count: int
    created_at: str


class IncidentListResponse(BaseModel):
    incidents: list[IncidentSummaryItem]
    stats: dict


class IncidentDetailResponse(BaseModel):
    incident_id: str
    created_at: str
    source_files: list[str]
    parsed_log_count: int
    filtered_noise_count: int
    relevant_logs: list[dict]
    report: IncidentReport


class HealthResponse(BaseModel):
    status: str
    version: str
    llm_provider: str
    llm_configured: bool
    embedding_provider: str
    runbook_count: int
    incident_count: int


class DemoScenarioSummary(BaseModel):
    id: str
    title: str
    description: str


class DemoScenarioRunbook(BaseModel):
    filename: str
    content: str


class DemoScenarioResponse(DemoScenarioSummary):
    log_filename: str
    logs: str
    runbooks: list[DemoScenarioRunbook]
