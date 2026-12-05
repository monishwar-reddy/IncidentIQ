"""Module A: File Ingestion package."""

from app.ingestion.validator import (
    ALLOWED_ALL_EXTENSIONS,
    ALLOWED_LOG_EXTENSIONS,
    ALLOWED_RUNBOOK_EXTENSIONS,
    IngestedDocument,
    IngestionError,
    validate_and_ingest_file,
)

__all__ = [
    "ALLOWED_ALL_EXTENSIONS",
    "ALLOWED_LOG_EXTENSIONS",
    "ALLOWED_RUNBOOK_EXTENSIONS",
    "IngestedDocument",
    "IngestionError",
    "validate_and_ingest_file",
]
