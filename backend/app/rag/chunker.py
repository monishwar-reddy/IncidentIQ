"""Markdown runbook section chunker preserving exact source text and line ranges."""

from dataclasses import dataclass
import re
import uuid

_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")


@dataclass(frozen=True)
class RunbookChunk:
    chunk_id: str
    document_id: str
    document_name: str
    section_heading: str
    content: str
    source_location: str


def chunk_markdown_runbook(
    document_id: str,
    document_name: str,
    raw_text: str,
    max_chunk_chars: int = 1800,
) -> tuple[list[RunbookChunk], int]:
    """Split Markdown by headings while keeping exact original text and line ranges."""
    lines = raw_text.splitlines()
    sections: list[tuple[str, int, int, str]] = []

    current_heading = "Overview"
    section_start = 1
    buffer: list[str] = []
    heading_count = 0

    for line_no, line in enumerate(lines, start=1):
        m = _HEADING_RE.match(line)
        if m:
            if buffer and any(b.strip() for b in buffer):
                sections.append((current_heading, section_start, line_no - 1, "\n".join(buffer).strip()))
            current_heading = m.group(2).strip()
            heading_count += 1
            section_start = line_no
            buffer = [line]
        else:
            buffer.append(line)

    if buffer and any(b.strip() for b in buffer):
        sections.append((current_heading, section_start, len(lines), "\n".join(buffer).strip()))

    if not sections and raw_text.strip():
        sections.append(("Overview", 1, len(lines), raw_text.strip()))

    chunks: list[RunbookChunk] = []
    for heading, start_ln, end_ln, text in sections:
        if len(text) <= max_chunk_chars:
            chunks.append(
                RunbookChunk(
                    chunk_id=f"{document_id[:8]}-{uuid.uuid4().hex[:8]}",
                    document_id=document_id,
                    document_name=document_name,
                    section_heading=heading,
                    content=text,
                    source_location=f"{document_name}:L{start_ln}-L{end_ln}",
                )
            )
        else:
            # Split long sections on paragraph boundaries without altering text inside paragraphs
            paragraphs = text.split("\n\n")
            current_parts: list[str] = []
            current_len = 0
            part_idx = 1
            for para in paragraphs:
                if current_parts and current_len + len(para) > max_chunk_chars:
                    chunks.append(
                        RunbookChunk(
                            chunk_id=f"{document_id[:8]}-{uuid.uuid4().hex[:8]}",
                            document_id=document_id,
                            document_name=document_name,
                            section_heading=f"{heading} (Part {part_idx})",
                            content="\n\n".join(current_parts),
                            source_location=f"{document_name}:L{start_ln}-L{end_ln}",
                        )
                    )
                    part_idx += 1
                    current_parts = [para]
                    current_len = len(para)
                else:
                    current_parts.append(para)
                    current_len += len(para) + 2
            if current_parts:
                chunks.append(
                    RunbookChunk(
                        chunk_id=f"{document_id[:8]}-{uuid.uuid4().hex[:8]}",
                        document_id=document_id,
                        document_name=document_name,
                        section_heading=heading if part_idx == 1 else f"{heading} (Part {part_idx})",
                        content="\n\n".join(current_parts),
                        source_location=f"{document_name}:L{start_ln}-L{end_ln}",
                    )
                )

    return chunks, max(heading_count, 1)
