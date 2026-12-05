"""Application settings loaded from environment variables."""

from functools import lru_cache
import os
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_runtime_dir(local_path: str, cloud_run_path: str) -> str:
    return cloud_run_path if os.getenv("K_SERVICE") else local_path


class Settings(BaseSettings):
    """Centralized runtime configuration for IncidentIQ."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "IncidentIQ"
    app_version: str = "1.0.0"

    # Server / Cloud Run PORT & static React bundle
    port: int = 8080
    static_dir: str = ""

    # LLM settings
    llm_provider: str = "gemini"  # gemini | mock
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    llm_max_retries: int = 2
    llm_timeout_seconds: int = 45

    # Embedding / RAG settings
    embedding_provider: str = "local_fallback"  # local_fallback | sentence_transformers
    embedding_model: str = "all-MiniLM-L6-v2"

    # Storage paths (uses /tmp when running on Cloud Run K_SERVICE; uploaded logs stay in memory only)
    database_path: str = _default_runtime_dir("./backend/storage/incidentiq.db", "/tmp/incidentiq.db")
    chroma_persist_dir: str = _default_runtime_dir("./backend/chroma_data", "/tmp/chroma_data")

    # Ingestion limits
    max_upload_size_mb: int = 5
    max_files_per_incident: int = 20
    max_in_memory_batches: int = 20

    # CORS
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def resolve_static_dir(self) -> Path | None:
        candidates = [
            Path(self.static_dir) if self.static_dir else None,
            Path(__file__).resolve().parents[3] / "frontend" / "dist",
            Path("/app/static"),
        ]
        for cand in candidates:
            if cand and cand.is_dir() and (cand / "index.html").is_file():
                return cand
        return None

    def ensure_runtime_dirs(self) -> None:
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.chroma_persist_dir).mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
