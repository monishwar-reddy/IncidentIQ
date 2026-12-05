"""Module C: Deterministic rule-based and threshold-based anomaly detector."""

from collections import defaultdict
import re

from app.log_analyzer.parser import LogAnalysisSummary, ParsedLogEvent
from app.schemas.incident import AnomalyItem, Severity

_ANOMALY_RULES: list[tuple[str, Severity, str, re.Pattern[str]]] = [
    (
        "db_connection_exhaustion",
        Severity.CRITICAL,
        "Database connection pool exhaustion or slot saturation",
        re.compile(
            r"(connection\s+pool\s+(exhausted|full|timeout|saturated)|"
            r"too\s+many\s+connections|remaining\s+connection\s+slots|"
            r"hikaripool.*(?:timeout|not\s+available)|cannot\s+acquire\s+connection|"
            r"max_connections\s+reached|pool\s+exhausted)",
            re.IGNORECASE,
        ),
    ),
    (
        "memory_issue",
        Severity.CRITICAL,
        "Out-of-memory or heap exhaustion detected",
        re.compile(
            r"(oomkilled|out\s+of\s+memory|outofmemoryerror|heap\s+space|"
            r"memory\s+limit\s+exceeded|cannot\s+allocate\s+memory|gc\s+overhead)",
            re.IGNORECASE,
        ),
    ),
    (
        "connection_failure",
        Severity.HIGH,
        "Network or socket connection failure",
        re.compile(
            r"(econnrefused|econnreset|connection\s+(refused|reset|closed|failed|dropped)|"
            r"dial\s+tcp.*refused|broken\s+pipe|could\s+not\s+connect)",
            re.IGNORECASE,
        ),
    ),
    (
        "timeout",
        Severity.HIGH,
        "Request or upstream timeout detected",
        re.compile(
            r"(timed?\s*out|timeout\s+exceeded|deadline\s+exceeded|"
            r"504\s+gateway\s+time-?out|read\s+timeout|request\s+timeout)",
            re.IGNORECASE,
        ),
    ),
    (
        "authentication_failure",
        Severity.HIGH,
        "Authentication or token validation failure",
        re.compile(
            r"(auth(?:entication)?\s+(failed|error|service\s+unavailable|timeout)|"
            r"invalid\s+(token|jwt|credentials)|unauthorized|401\s+unauthorized|token\s+verification\s+failed)",
            re.IGNORECASE,
        ),
    ),
    (
        "dependency_failure",
        Severity.HIGH,
        "Downstream or upstream dependency failure",
        re.compile(
            r"(502\s+bad\s+gateway|503\s+service\s+unavailable|upstream\s+(error|failed|unavailable)|"
            r"circuit\s+breaker\s+(open|tripped)|dns\s+resolution\s+failed|dependency\s+failed)",
            re.IGNORECASE,
        ),
    ),
    (
        "critical_error",
        Severity.CRITICAL,
        "Critical or fatal application failure",
        re.compile(r"\b(critical|fatal|panic|unhandled\s+exception|segmentation\s+fault)\b", re.IGNORECASE),
    ),
]


def detect_anomalies(summary: LogAnalysisSummary) -> list[AnomalyItem]:
    """Run deterministic pattern, repetition, and spike anomaly detection."""
    anomalies: list[AnomalyItem] = []
    counter = 0

    # Group matches by (category, service, source_file)
    grouped: dict[tuple[str, str, str], list[ParsedLogEvent]] = defaultdict(list)
    rule_meta: dict[str, tuple[Severity, str]] = {}

    for ev in summary.parsed_events:
        text = f"{ev.level} {ev.exception_type or ''} {ev.message}"
        matched_any = False
        for category, sev, desc, pattern in _ANOMALY_RULES:
            if pattern.search(text):
                grouped[(category, ev.service, ev.source_file)].append(ev)
                rule_meta[category] = (sev, desc)
                matched_any = True
        # Catch generic CRITICAL/FATAL events not matched by specific rules
        if not matched_any and ev.severity == Severity.CRITICAL:
            grouped[("critical_error", ev.service, ev.source_file)].append(ev)
            rule_meta["critical_error"] = (Severity.CRITICAL, "Critical severity log event")

    for (category, service, source_file), events in grouped.items():
        counter += 1
        sev, desc = rule_meta[category]
        timestamps = [e.timestamp for e in events if e.timestamp]
        anomalies.append(
            AnomalyItem(
                anomaly_id=f"ANOM-{counter:03d}",
                category=category,
                severity=sev,
                service=service,
                description=f"{desc} ({len(events)} occurrence(s) in {service})",
                count=len(events),
                first_seen=timestamps[0] if timestamps else None,
                last_seen=timestamps[-1] if timestamps else None,
                source_file=source_file,
                line_numbers=[e.line_number for e in events[:30]],
                detection_method="deterministic_rule",
            )
        )

    # Repeated exception clusters (>= 3 occurrences)
    for grp in summary.repeated_groups:
        if grp["count"] >= 3:
            counter += 1
            anomalies.append(
                AnomalyItem(
                    anomaly_id=f"ANOM-{counter:03d}",
                    category="repeated_exception",
                    severity=Severity.HIGH,
                    service=grp["service"],
                    description=f"Repeated error pattern ({grp['count']}x): {grp['sample_message'][:120]}",
                    count=grp["count"],
                    first_seen=grp["first_seen"],
                    last_seen=grp["last_seen"],
                    source_file=grp["source_file"],
                    line_numbers=grp["line_numbers"],
                    detection_method="deterministic_repetition_rule",
                )
            )

    # Error spikes across 60s windows
    for spike in summary.spikes:
        counter += 1
        anomalies.append(
            AnomalyItem(
                anomaly_id=f"ANOM-{counter:03d}",
                category="error_spike",
                severity=Severity.HIGH,
                service=", ".join(spike.services) or "unknown",
                description=(
                    f"Error volume spike at {spike.window_start}: "
                    f"{spike.count} errors vs {spike.baseline_avg} avg/min"
                ),
                count=spike.count,
                first_seen=spike.window_start,
                last_seen=spike.window_start,
                source_file=summary.parsed_events[0].source_file if summary.parsed_events else "logs",
                line_numbers=[],
                detection_method="threshold_window_rule",
            )
        )

    # Sort highest severity first, then count descending
    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.UNKNOWN: 4,
    }
    anomalies.sort(key=lambda a: (sev_rank.get(a.severity, 9), -a.count))
    return anomalies
