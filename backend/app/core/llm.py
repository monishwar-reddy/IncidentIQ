"""Configurable LLM provider interface with Google Gemini implementation."""

from abc import ABC, abstractmethod
import json
import re
from typing import Any

from app.core.config import get_settings


class LLMConfigurationError(RuntimeError):
    """Raised when the configured LLM provider is missing credentials or setup."""


class LLMInvocationError(RuntimeError):
    """Raised when the LLM provider fails or returns unparseable output."""


class LLMProvider(ABC):
    @abstractmethod
    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Generate a parsed JSON object from the model."""


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse strict JSON text (stripping accidental code fences only if needed)."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        raise ValueError("Model output must be a JSON object.")
    return data


class GeminiLLMProvider(LLMProvider):
    """Google Gemini API provider using google-genai SDK."""

    def __init__(self, api_key: str | None = None, model: str | None = None, timeout_seconds: int | None = None) -> None:
        settings = get_settings()
        self.api_key = (api_key if api_key is not None else settings.gemini_api_key).strip()
        self.model = model or settings.gemini_model
        self.timeout_seconds = timeout_seconds or settings.llm_timeout_seconds

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        if not self.api_key:
            raise LLMConfigurationError(
                "GEMINI_API_KEY is not configured. Set GEMINI_API_KEY in your environment or .env file."
            )

        from google import genai
        from google.genai import types

        client = genai.Client(api_key=self.api_key)
        try:
            response = client.models.generate_content(
                model=self.model,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    temperature=0.1,
                ),
            )
        except Exception as exc:
            raise LLMInvocationError(f"Gemini API request failed: {type(exc).__name__}") from exc

        text = getattr(response, "text", None)
        if not text:
            raise LLMInvocationError("Gemini API returned an empty response.")

        try:
            return extract_json_object(text)
        except Exception as exc:
            raise LLMInvocationError(f"Gemini API returned malformed JSON: {exc}") from exc


def get_llm_provider() -> LLMProvider:
    settings = get_settings()
    if settings.llm_provider == "gemini":
        return GeminiLLMProvider()
    raise LLMConfigurationError(f"Unsupported LLM_PROVIDER '{settings.llm_provider}'.")
