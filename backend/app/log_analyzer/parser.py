"""Module B: Multi-format log parsing, deduplication, spike & correlation detection."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import re
from typing import Optional

from app.ingestion.validator import IngestedDocument
from app.schemas.incident import Severity

# Timestamp regexes
_ISO_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_SYSLOG_TS_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")

_LEVEL_RE = re.compile(
    r"\b(?P<lvl>CRITICAL|FATAL|PANIC|ERROR|ERR|WARN|WARNING|INFO|DEBUG|TRACE)\b",
    re.IGNORECASE,
)
_SERVICE_KV_RE = re.compile(
    r"\b(?:service|svc|app|component|logger)[=:]\s*[\"']?(?P<svc>[A-Za-z0-9._-]+)[\"']?",
    re.IGNORECASE,
)
_BRACKET_SVC_RE = re.compile(r"\[(?P<svc>[a-z][a-z0-9._-]{1,40})\]")
_REQ_ID_RE = re.compile(
    r"\b(?:req(?:uest)?[_-]?id|x-request-id)[=:]\s*[\"']?(?P<id>[A-Za-z0-9._-]+)[\"']?",
    re.IGNORECASE,
)
_CORR_ID_RE = re.compile(
    r"\b(?:corr(?:elation)?[_-]?id|trace[_-]?id|traceparent)[=:]\s*[\"']?(?P<id>[A-Za-z0-9._-]+)[\"']?",
    re.IGNORECASE,
)
_EXCEPTION_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_]*(?:Error|Exception|Timeout|Failure|Exhausted)|OOMKilled|SQLSTATE\[[A-Z0-9]+\])\b"
)
_STACK_FRAME_RE = re.compile(
    r"^\s*(at\s+\S+|File\s+\"[^\"]+\",\s+line\s+\d+|Caused by:|Traceback \(most recent call last\):|\.\.\.\s+\d+\s+more)"
)

# Normalization for duplicate grouping
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_NUM_RE = re.compile(r"\b\d+\b")

_NOISE_HINT_RE = re.compile(
    r"(error|fail|exception|timeout|refused|exhausted|oom|panic|50[0-4]|40[13]|unhealthy|retry|degraded)",
    re.IGNORECASE,
)


@dataclass
class ParsedLogEvent:
    source_file: str
    line_number: int
    raw_line: str
    timestamp: Optional[str] = None
    epoch_seconds: Optional[float] = None
    level: str = "INFO"
    severity: Severity = Severity.UNKNOWN
    service: str = "unknown"
    message: str = ""
    exception_type: Optional[str] = None
    stack_trace: list[str] = field(default_factory=list)
    request_id: Optional[str] = None
    correlation_id: Optional[str] = None
    fingerprint: str = ""
    is_malformed: bool = False


@dataclass
class SpikeWindow:
    window_start: str
    count: int
    baseline_avg: float
    services: list[str]


@dataclass
class CorrelationChain:
    correlation_id: str
    services: list[str]
    events: list[ParsedLogEvent]


@dataclass
class LogAnalysisSummary:
    total_lines: int
    parsed_events: list[ParsedLogEvent]
    relevant_events: list[ParsedLogEvent]
    filtered_noise_count: int
    services_detected: list[str]
    repeated_groups: list[dict]
    spikes: list[SpikeWindow]
    correlation_chains: list[CorrelationChain]
    service_error_counts: dict[str, int]
    malformed_lines: list[dict]


def _map_level_to_severity(level: str) -> Severity:
    lvl = level.upper()
    if lvl in {"CRITICAL", "FATAL", "PANIC"}:
        return Severity.CRITICAL
    if lvl in {"ERROR", "ERR"}:
        return Severity.HIGH
    if lvl in {"WARN", "WARNING"}:
        return Severity.MEDIUM
    if lvl in {"INFO", "DEBUG", "TRACE"}:
        return Severity.LOW
    return Severity.UNKNOWN


def _parse_epoch(ts_str: Optional[str]) -> Optional[float]:
    if not ts_str:
        return None
    cleaned = ts_str.strip().replace(",", ".")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(cleaned)
            else:
                dt = datetime.strptime(cleaned, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def _compute_fingerprint(service: str, message: str, exc: Optional[str]) -> str:
    msg = _UUID_RE.sub("<UUID>", message)
    msg = _IP_RE.sub("<IP>", msg)
    msg = _NUM_RE.sub("<N>", msg)
    msg = re.sub(r"\s+", " ", msg).strip()[:160]
    return f"{service}|{exc or '-'}|{msg}"


def _parse_json_obj(obj: dict, source_file: str, line_number: int, raw_line: str) -> ParsedLogEvent:
    ts = obj.get("timestamp") or obj.get("ts") or obj.get("time") or obj.get("@timestamp")
    ts_str = str(ts) if ts is not None else None
    lvl = str(obj.get("level") or obj.get("severity") or obj.get("lvl") or "INFO").upper()
    svc = str(
        obj.get("service")
        or obj.get("service_name")
        or obj.get("app")
        or obj.get("component")
        or obj.get("logger")
        or "unknown"
    )
    msg = str(obj.get("message") or obj.get("msg") or obj.get("error") or raw_line)
    exc = obj.get("exception") or obj.get("exception_type") or obj.get("error_type")
    if not exc:
        m_exc = _EXCEPTION_RE.search(msg)
        exc = m_exc.group(1) if m_exc else None
    req_id = obj.get("request_id") or obj.get("req_id")
    corr_id = obj.get("correlation_id") or obj.get("trace_id") or obj.get("corr_id")
    stack = obj.get("stack_trace") or obj.get("stack")
    stack_lines = stack if isinstance(stack, list) else ([str(stack)] if stack else [])

    ev = ParsedLogEvent(
        source_file=source_file,
        line_number=line_number,
        raw_line=raw_line,
        timestamp=ts_str,
        epoch_seconds=_parse_epoch(ts_str),
        level=lvl,
        severity=_map_level_to_severity(lvl),
        service=svc,
        message=msg,
        exception_type=str(exc) if exc else None,
        stack_trace=[str(s) for s in stack_lines],
        request_id=str(req_id) if req_id else None,
        correlation_id=str(corr_id) if corr_id else None,
    )
    ev.fingerprint = _compute_fingerprint(ev.service, ev.message, ev.exception_type)
    return ev


def _parse_plain_line(raw_line: str, source_file: str, line_number: int) -> ParsedLogEvent:
    ts_match = _ISO_TS_RE.search(raw_line) or _SYSLOG_TS_RE.search(raw_line)
    ts_str = ts_match.group("ts") if ts_match else None

    lvl_match = _LEVEL_RE.search(raw_line)
    lvl = lvl_match.group("lvl").upper() if lvl_match else "UNKNOWN"
    if lvl == "UNKNOWN" and _NOISE_HINT_RE.search(raw_line):
        lvl = "ERROR"

    svc_match = _SERVICE_KV_RE.search(raw_line) or _BRACKET_SVC_RE.search(raw_line)
    svc = svc_match.group("svc") if svc_match else _infer_service_from_filename(source_file)

    req_match = _REQ_ID_RE.search(raw_line)
    corr_match = _CORR_ID_RE.search(raw_line)
    exc_match = _EXCEPTION_RE.search(raw_line)

    ev = ParsedLogEvent(
        source_file=source_file,
        line_number=line_number,
        raw_line=raw_line,
        timestamp=ts_str,
        epoch_seconds=_parse_epoch(ts_str),
        level=lvl,
        severity=_map_level_to_severity(lvl),
        service=svc,
        message=raw_line.strip(),
        exception_type=exc_match.group(1) if exc_match else None,
        request_id=req_match.group("id") if req_match else None,
        correlation_id=corr_match.group("id") if corr_match else None,
    )
    ev.fingerprint = _compute_fingerprint(ev.service, ev.message, ev.exception_type)
    return ev


def _infer_service_from_filename(filename: str) -> str:
    stem = re.sub(r"\.(log|txt|json)$", "", filename, flags=re.I)
    stem = re.sub(r"[^A-Za-z0-9._-]", "-", stem).strip("-")
    return stem or "unknown"


def preprocess_logs(documents: list[IngestedDocument]) -> LogAnalysisSummary:
    """Parse ingested log documents, attach stack traces, detect spikes/correlations, filter noise."""
    parsed_events: list[ParsedLogEvent] = []
    malformed_lines: list[dict] = []
    total_lines = 0

    for doc in documents:
        total_lines += len(doc.lines)

        # Whole-file JSON array/object support
        if doc.extension == ".json":
            stripped_full = doc.raw_text.strip()
            if stripped_full.startswith("["):
                try:
                    arr = json.loads(stripped_full)
                    if isinstance(arr, list):
                        for idx, item in enumerate(arr, start=1):
                            if isinstance(item, dict):
                                parsed_events.append(_parse_json_obj(item, doc.filename, idx, json.dumps(item)))
                            else:
                                parsed_events.append(_parse_plain_line(str(item), doc.filename, idx))
                        continue
                except json.JSONDecodeError:
                    pass

        last_event: Optional[ParsedLogEvent] = None
        for ln in doc.lines:
            text = ln.text
            if not text.strip():
                continue

            # Attach stack trace continuation lines to previous event
            if last_event is not None and _STACK_FRAME_RE.match(text):
                last_event.stack_trace.append(text.rstrip())
                if last_event.severity in {Severity.LOW, Severity.UNKNOWN}:
                    last_event.severity = Severity.HIGH
                    last_event.level = "ERROR"
                continue

            stripped = text.strip()
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    if isinstance(obj, dict):
                        ev = _parse_json_obj(obj, ln.source_file, ln.line_number, text)
                        parsed_events.append(ev)
                        last_event = ev
                        continue
                except json.JSONDecodeError:
                    malformed_lines.append(
                        {
                            "source_file": ln.source_file,
                            "line_number": ln.line_number,
                            "excerpt": stripped[:160],
                            "reason": "Malformed JSON log entry; parsed as plain text.",
                        }
                    )
                    ev = _parse_plain_line(text, ln.source_file, ln.line_number)
                    ev.is_malformed = True
                    parsed_events.append(ev)
                    last_event = ev
                    continue

            ev = _parse_plain_line(text, ln.source_file, ln.line_number)
            parsed_events.append(ev)
            last_event = ev

    # Sort copy by timestamp when available (stable sort preserves line order for ties/missing timestamps)
    # Identify relevant events (errors/warnings/hints + +/- 1 context neighbors)
    relevant_indices: set[int] = set()
    for idx, ev in enumerate(parsed_events):
        is_sig = ev.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM} or bool(
            _NOISE_HINT_RE.search(ev.message)
        )
        if is_sig:
            relevant_indices.add(idx)
            if idx - 1 >= 0:
                relevant_indices.add(idx - 1)
            if idx + 1 < len(parsed_events):
                relevant_indices.add(idx + 1)

    relevant_events = [parsed_events[i] for i in sorted(relevant_indices)]
    filtered_noise_count = max(0, len(parsed_events) - len(relevant_events))

    # Repeated error groups
    fp_buckets: dict[str, list[ParsedLogEvent]] = defaultdict(list)
    for ev in parsed_events:
        if ev.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}:
            fp_buckets[ev.fingerprint].append(ev)

    repeated_groups = []
    for fp, group in sorted(fp_buckets.items(), key=lambda kv: len(kv[1]), reverse=True):
        if len(group) >= 2:
            repeated_groups.append(
                {
                    "fingerprint": fp,
                    "service": group[0].service,
                    "exception_type": group[0].exception_type,
                    "count": len(group),
                    "sample_message": group[0].message[:200],
                    "source_file": group[0].source_file,
                    "line_numbers": [g.line_number for g in group[:25]],
                    "first_seen": group[0].timestamp,
                    "last_seen": group[-1].timestamp,
                }
            )

    # Error spikes in 60-second buckets
    bucket_events: dict[int, list[ParsedLogEvent]] = defaultdict(list)
    for ev in parsed_events:
        if ev.epoch_seconds is not None and ev.severity in {Severity.CRITICAL, Severity.HIGH}:
            bucket = int(ev.epoch_seconds // 60)
            bucket_events[bucket].append(ev)

    spikes: list[SpikeWindow] = []
    if bucket_events:
        counts = [len(v) for v in bucket_events.values()]
        avg = sum(counts) / len(counts)
        for bucket, evs in sorted(bucket_events.items()):
            if len(evs) >= max(4, int(avg * 2.0)):
                dt_str = datetime.fromtimestamp(bucket * 60, tz=timezone.utc).isoformat()
                spikes.append(
                    SpikeWindow(
                        window_start=dt_str,
                        count=len(evs),
                        baseline_avg=round(avg, 2),
                        services=sorted({e.service for e in evs}),
                    )
                )

    # Correlation chains (by correlation_id or request_id across events)
    corr_map: dict[str, list[ParsedLogEvent]] = defaultdict(list)
    for ev in parsed_events:
        cid = ev.correlation_id or ev.request_id
        if cid:
            corr_map[cid].append(ev)

    correlation_chains: list[CorrelationChain] = []
    for cid, evs in corr_map.items():
        svcs = list(dict.fromkeys(e.service for e in evs))
        if len(svcs) >= 2 or any(e.severity in {Severity.CRITICAL, Severity.HIGH} for e in evs):
            ordered = sorted(evs, key=lambda e: (e.epoch_seconds is None, e.epoch_seconds or 0.0, e.line_number))
            correlation_chains.append(CorrelationChain(correlation_id=cid, services=svcs, events=ordered))

    service_error_counts: Counter[str] = Counter()
    services_set: set[str] = set()
    for ev in parsed_events:
        if ev.service and ev.service != "unknown":
            services_set.add(ev.service)
        if ev.severity in {Severity.CRITICAL, Severity.HIGH}:
            service_error_counts[ev.service] += 1

    return LogAnalysisSummary(
        total_lines=total_lines,
        parsed_events=parsed_events,
        relevant_events=relevant_events,
        filtered_noise_count=filtered_noise_count,
        services_detected=sorted(services_set),
        repeated_groups=repeated_groups,
        spikes=spikes,
        correlation_chains=correlation_chains,
        service_error_counts=dict(service_error_counts),
        malformed_lines=malformed_lines,
    )
