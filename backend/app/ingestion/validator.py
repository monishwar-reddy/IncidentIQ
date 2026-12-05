"""Module A: File Ingestion and validation."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import uuid

from app.core.config import get_settings
from app.core.security import UntrustedLine, scan_text_for_injections
from app.schemas.incident import SecurityWarning

ALLOWED_LOG_EXTENSIONS = {".log", ".txt", ".json"}
ALLOWED_RUNBOOK_EXTENSIONS = {".md"}
ALLOWED_ALL_EXTENSIONS = ALLOWED_LOG_EXTENSIONS | ALLOWED_RUNBOOK_EXTENSIONS

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


class IngestionError(ValueError):
    """Raised when an uploaded file fails security or structural validation."""


@dataclass(frozen=True)
class IngestedDocument:
    file_id: str
    filename: str
    extension: str
    size_bytes: int
    lines: list[UntrustedLine]
    raw_text: str
    security_warnings: list[SecurityWarning]
    structural_notes: list[str]


def sanitize_filename(filename: str) -> str:
    base = Path(filename or "").name.strip()
    if not base:
        raise IngestionError("Filename is missing.")
    sanitized = _SAFE_FILENAME_RE.sub("_", base)
    if sanitized.startswith("."):
        sanitized = f"file{sanitized}"
    return sanitized


def decode_bytes_safely(raw_bytes: bytes, filename: str) -> str:
    if not raw_bytes or len(raw_bytes.strip()) == 0:
        raise IngestionError(f"File '{filename}' is empty.")
    if b"\x00" in raw_bytes:
        raise IngestionError(f"File '{filename}' appears to be binary (contains null bytes).")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw_bytes.decode("latin-1")
        except UnicodeDecodeError as exc:
            raise IngestionError(f"File '{filename}' has unsupported character encoding.") from exc


def validate_and_ingest_file(
    filename: str,
    raw_bytes: bytes,
    allowed_extensions: set[str],
    max_size_bytes: int | None = None,
) -> IngestedDocument:
    """Validate file extension, size, encoding, and structure; preserve exact line numbers."""
    settings = get_settings()
    limit = max_size_bytes if max_size_bytes is not None else settings.max_upload_bytes

    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in allowed_extensions:
        allowed_str = ", ".join(sorted(allowed_extensions))
        raise IngestionError(
            f"Unsupported file extension '{ext or '(none)'}' for '{safe_name}'. Allowed: {allowed_str}."
        )

    size_bytes = len(raw_bytes)
    if size_bytes == 0:
        raise IngestionError(f"File '{safe_name}' is empty (0 bytes).")
    if size_bytes > limit:
        raise IngestionError(
            f"File '{safe_name}' exceeds maximum size of {limit // (1024 * 1024)} MB."
        )

    text = decode_bytes_safely(raw_bytes, safe_name)
    raw_lines = text.splitlines()
    if not raw_lines or all(not ln.strip() for ln in raw_lines):
        raise IngestionError(f"File '{safe_name}' contains only whitespace.")

    structural_notes: list[str] = []

    if ext == ".json":
        # Support either valid JSON document (object/array) OR JSONL with at least 1 valid JSON object line.
        valid_json_ok = False
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                valid_json_ok = True
        except json.JSONDecodeError:
            # Check JSONL line by line
            valid_lines = 0
            malformed_lines = 0
            for ln in raw_lines:
                stripped = ln.strip()
                if not stripped:
                    continue
                try:
                    json.loads(stripped)
                    valid_lines += 1
                except json.JSONDecodeError:
                    malformed_lines += 1
            if valid_lines > 0:
                valid_json_ok = True
                if malformed_lines > 0:
                    structural_notes.append(
                        f"{safe_name}: {malformed_lines} malformed JSON line(s) preserved for diagnostic inspection."
                    )
        if not valid_json_ok:
            raise IngestionError(f"File '{safe_name}' contains malformed JSON structure.")

    if ext == ".md":
        if not any(ln.lstrip().startswith("#") for ln in raw_lines):
            structural_notes.append(
                f"{safe_name}: No Markdown headings found; whole document will be indexed as a single section."
            )

    lines = [
        UntrustedLine(source_file=safe_name, line_number=idx, text=line)
        for idx, line in enumerate(raw_lines, start=1)
    ]
    security_warnings = scan_text_for_injections(lines)

    return IngestedDocument(
        file_id=str(uuid.uuid4()),
        filename=safe_name,
        extension=ext,
        size_bytes=size_bytes,
        lines=lines,
        raw_text=text,
        security_warnings=security_warnings,
        structural_notes=structural_notes,
    )
