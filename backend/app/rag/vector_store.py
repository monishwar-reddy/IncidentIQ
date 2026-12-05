"""ChromaDB + SQLite hybrid semantic and keyword runbook retrieval."""

from dataclasses import asdict
from datetime import datetime, timezone
import math
import re
from typing import Optional
import uuid

import chromadb
from chromadb.config import Settings as ChromaSettings

from app.core.config import get_settings
from app.database.sqlite_store import SQLiteStore
from app.ingestion.validator import IngestedDocument
from app.rag.chunker import chunk_markdown_runbook
from app.rag.embeddings import EmbeddingProvider, create_embedding_provider
from app.schemas.api import RetrievedChunk

_WORD_RE = re.compile(r"[a-z0-9_.-]{2,}")


def _tokenize(text: str) -> list[str]:
    return _WORD_RE.findall(text.lower())


def _keyword_bm25_score(query_tokens: list[str], doc_text: str, avg_doc_len: float = 120.0) -> float:
    if not query_tokens or not doc_text:
        return 0.0
    doc_tokens = _tokenize(doc_text)
    if not doc_tokens:
        return 0.0
    freq: dict[str, int] = {}
    for tok in doc_tokens:
        freq[tok] = freq.get(tok, 0) + 1

    k1 = 1.5
    b = 0.75
    dl = len(doc_tokens)
    score = 0.0
    for qt in set(query_tokens):
        tf = freq.get(qt, 0)
        if tf == 0:
            continue
        denom = tf + k1 * (1 - b + b * (dl / max(avg_doc_len, 1.0)))
        score += (tf * (k1 + 1)) / denom

    # Normalize roughly into [0, 1]
    return min(1.0, score / max(len(set(query_tokens)) * 1.8, 1.0))


class RunbookKnowledgeBase:
    """Manages runbook indexing in ChromaDB + SQLite and hybrid retrieval."""

    def __init__(
        self,
        store: Optional[SQLiteStore] = None,
        persist_dir: Optional[str] = None,
        embedding_provider: Optional[EmbeddingProvider] = None,
    ) -> None:
        settings = get_settings()
        self.store = store or SQLiteStore()
        self.persist_dir = persist_dir or settings.chroma_persist_dir
        self.embedder = embedding_provider or create_embedding_provider(
            settings.embedding_provider, settings.embedding_model
        )
        self._client = chromadb.PersistentClient(
            path=self.persist_dir,
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        self._collection = self._client.get_or_create_collection(
            name="incidentiq_runbooks",
            embedding_function=None,
            metadata={"hnsw:space": "cosine"},
        )

    def index_runbook(self, doc: IngestedDocument) -> dict:
        document_id = doc.file_id or str(uuid.uuid4())
        # Remove prior Chroma vectors if replacing same filename
        existing = self.store.get_runbook_by_filename(doc.filename)
        if existing:
            self._delete_from_chroma(existing["document_id"])

        chunks, section_count = chunk_markdown_runbook(document_id, doc.filename, doc.raw_text)
        chunk_dicts = [asdict(c) for c in chunks]

        if chunks:
            embeddings = self.embedder.embed([f"{c.section_heading}\n{c.content}" for c in chunks])
            self._collection.upsert(
                ids=[c.chunk_id for c in chunks],
                embeddings=embeddings,
                documents=[c.content for c in chunks],
                metadatas=[
                    {
                        "document_id": c.document_id,
                        "document_name": c.document_name,
                        "section_heading": c.section_heading,
                        "source_location": c.source_location,
                    }
                    for c in chunks
                ],
            )

        meta = {
            "document_id": document_id,
            "filename": doc.filename,
            "section_count": section_count,
            "chunk_count": len(chunks),
            "indexing_status": "INDEXED" if chunks else "EMPTY",
            "uploaded_at": datetime.now(timezone.utc).isoformat(),
            "security_warnings": [w.model_dump() for w in doc.security_warnings],
        }
        self.store.save_runbook(meta, chunk_dicts)
        return meta

    def _delete_from_chroma(self, document_id: str) -> None:
        try:
            self._collection.delete(where={"document_id": document_id})
        except Exception:
            pass

    def delete_runbook(self, document_id: str) -> bool:
        self._delete_from_chroma(document_id)
        return self.store.delete_runbook(document_id)

    def search(self, query: str, top_k: int = 5) -> list[RetrievedChunk]:
        all_chunks = self.store.list_all_chunks()
        if not all_chunks:
            return []

        # 1. Semantic scores from ChromaDB
        semantic_scores: dict[str, float] = {}
        try:
            q_vec = self.embedder.embed([query])[0]
            n_res = min(len(all_chunks), max(top_k * 3, 10))
            res = self._collection.query(query_embeddings=[q_vec], n_results=n_res)
            ids = (res.get("ids") or [[]])[0]
            dists = (res.get("distances") or [[]])[0]
            for cid, dist in zip(ids, dists):
                # Cosine distance in [0, 2] -> similarity in [0, 1]
                sim = max(0.0, min(1.0, 1.0 - (float(dist) / 2.0)))
                semantic_scores[cid] = sim
        except Exception:
            pass

        # 2. Keyword overlap scores across all stored chunks
        query_tokens = _tokenize(query)
        avg_len = sum(len(_tokenize(c["content"])) for c in all_chunks) / max(len(all_chunks), 1)

        ranked: list[RetrievedChunk] = []
        for ch in all_chunks:
            cid = ch["chunk_id"]
            sem = semantic_scores.get(cid, 0.0)
            kw = _keyword_bm25_score(
                query_tokens,
                f"{ch['document_name']} {ch['section_heading']} {ch['content']}",
                avg_doc_len=avg_len,
            )
            # Combined hybrid score; boost slightly when exact heading/term hits
            combined = 0.55 * sem + 0.45 * kw
            if combined <= 0.02 and kw == 0.0 and sem == 0.0:
                continue
            ranked.append(
                RetrievedChunk(
                    chunk_id=cid,
                    document_id=ch["document_id"],
                    document_name=ch["document_name"],
                    section_heading=ch["section_heading"],
                    content=ch["content"],
                    source_location=ch["source_location"],
                    score=round(combined, 4),
                    semantic_score=round(sem, 4),
                    keyword_score=round(kw, 4),
                )
            )

        ranked.sort(key=lambda r: r.score, reverse=True)
        return ranked[:top_k]
