"""Configurable embedding provider with lazy SentenceTransformers + lightweight local fallback."""

from abc import ABC, abstractmethod
import hashlib
import math
import re
from typing import Optional

_TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}")


class EmbeddingProvider(ABC):
    @abstractmethod
    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return L2-normalized embedding vectors for each text."""


class LocalFallbackEmbeddingProvider(EmbeddingProvider):
    """Deterministic zero-download feature-hashing + char-trigram vector embedder."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        lowered = text.lower()
        tokens = _TOKEN_RE.findall(lowered)

        # Word unigrams and bigrams
        for idx, tok in enumerate(tokens):
            h = int.from_bytes(hashlib.blake2b(tok.encode("utf-8"), digest_size=4).digest(), "little")
            vec[h % self.dim] += 2.0
            if idx + 1 < len(tokens):
                bigram = f"{tok}_{tokens[idx + 1]}"
                bh = int.from_bytes(hashlib.blake2b(bigram.encode("utf-8"), digest_size=4).digest(), "little")
                vec[bh % self.dim] += 1.5

        # Character 3-grams for partial technical term resilience
        compact = re.sub(r"\s+", " ", lowered)
        for i in range(max(0, len(compact) - 2)):
            tri = compact[i : i + 3]
            th = int.from_bytes(hashlib.blake2b(tri.encode("utf-8"), digest_size=4).digest(), "little")
            vec[th % self.dim] += 0.35

        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0:
            vec = [v / norm for v in vec]
        return vec

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]


class SentenceTransformerEmbeddingProvider(EmbeddingProvider):
    """Lazy-loading SentenceTransformers embedder (falls back safely if unavailable)."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        self.model_name = model_name
        self._model = None
        self._fallback = LocalFallbackEmbeddingProvider()

    def _load(self) -> None:
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name)

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        try:
            self._load()
            vectors = self._model.encode(texts, normalize_embeddings=True)
            return [v.tolist() for v in vectors]
        except Exception:
            return self._fallback.embed(texts)


def create_embedding_provider(provider_name: str, model_name: Optional[str] = None) -> EmbeddingProvider:
    if provider_name == "sentence_transformers":
        return SentenceTransformerEmbeddingProvider(model_name or "all-MiniLM-L6-v2")
    return LocalFallbackEmbeddingProvider()
