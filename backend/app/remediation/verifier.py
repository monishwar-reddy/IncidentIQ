"""Module F: Verifies remediation steps against retrieved runbook chunks and enforces human approval."""

import re

from app.schemas.api import RetrievedChunk
from app.schemas.incident import RemediationStep, RiskLevel

_DESTRUCTIVE_RE = re.compile(
    r"\b(restart|kill|terminate|drop|delete|truncate|flush|purge|rollback|scale\s+down|drain|reboot|reset)\b",
    re.IGNORECASE,
)


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def verify_and_ground_remediation(
    steps: list[RemediationStep],
    retrieved_chunks: list[RetrievedChunk],
) -> tuple[list[RemediationStep], list[str]]:
    """Verify that every cited runbook quote exists in retrieved chunks.

    Any unverified or missing-runbook step is explicitly marked as an investigative suggestion
    without fabricated citations. Destructive or medium+ risk actions always require human approval.
    """
    notes: list[str] = []
    chunks_by_doc: dict[str, list[RetrievedChunk]] = {}
    for ch in retrieved_chunks:
        chunks_by_doc.setdefault(ch.document_name.lower(), []).append(ch)

    verified_steps: list[RemediationStep] = []
    for idx, step in enumerate(steps, start=1):
        step.step = idx

        # Enforce human approval for destructive or non-low risk operations
        if step.risk != RiskLevel.LOW or _DESTRUCTIVE_RE.search(step.action):
            step.requires_human_approval = True

        # Always require human approval unless explicitly safe read-only verification
        src_upper = step.source_document.strip().upper()
        if step.is_investigative_suggestion or src_upper == "NONE" or src_upper.startswith("NONE ("):
            step.is_investigative_suggestion = True
            step.source_document = "NONE (Investigative Suggestion)"
            step.source_section = "No documented runbook section"
            step.source_quote = "No supporting runbook documentation found; verify manually before acting."
            step.requires_human_approval = True
            verified_steps.append(step)
            continue

        doc_chunks = chunks_by_doc.get(step.source_document.lower(), [])
        norm_quote = _normalize_ws(step.source_quote)

        matched_chunk = None
        if norm_quote and len(norm_quote) >= 8:
            for ch in doc_chunks:
                if norm_quote in _normalize_ws(ch.content):
                    matched_chunk = ch
                    break

        if matched_chunk is None:
            # Do NOT allow fabricated citations — downgrade to investigative suggestion
            notes.append(
                f"Step {idx} citation '{step.source_document} / {step.source_section}' could not be verified "
                f"verbatim against retrieved runbooks; downgraded to investigative suggestion."
            )
            step.is_investigative_suggestion = True
            step.source_document = "NONE (Investigative Suggestion)"
            step.source_section = "Unverified / missing runbook documentation"
            step.source_quote = "No verbatim supporting quotation found in retrieved runbooks."
            step.requires_human_approval = True
        else:
            # Align section heading to the real retrieved chunk heading
            step.source_document = matched_chunk.document_name
            step.source_section = matched_chunk.section_heading
            step.is_investigative_suggestion = False

        verified_steps.append(step)

    if not verified_steps and not retrieved_chunks:
        notes.append("No runbook sections matched this incident; remediation steps are investigative only.")

    return verified_steps, notes
