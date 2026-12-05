"""Strict Pydantic v2 schemas for IncidentIQ JSON reports."""

from enum import Enum
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_log_level(cls, level: str) -> "Severity":
        return cls._missing_(level) or cls.UNKNOWN

    @classmethod
    def _missing_(cls, value: object) -> "Severity | None":
        if not isinstance(value, str):
            return None
        aliases = {
            "CRITICAL": "CRITICAL",
            "FATAL": "CRITICAL",
            "PANIC": "CRITICAL",
            "HIGH": "HIGH",
            "ERROR": "HIGH",
            "ERR": "HIGH",
            "MEDIUM": "MEDIUM",
            "WARN": "MEDIUM",
            "WARNING": "MEDIUM",
            "LOW": "LOW",
            "INFO": "LOW",
            "DEBUG": "LOW",
            "TRACE": "LOW",
            "UNKNOWN": "UNKNOWN",
        }
        canonical = aliases.get(value.strip().upper())
        return cls(canonical) if canonical else None


class Status(str, Enum):
    INVESTIGATING = "INVESTIGATING"
    IDENTIFIED = "IDENTIFIED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class ConfirmationStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    UNCONFIRMED = "UNCONFIRMED"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_file: str = Field(..., min_length=1)
    line_number: Optional[int] = Field(default=None, ge=1)
    service: str = Field(default="unknown")
    timestamp: Optional[str] = None
    excerpt: str = Field(..., min_length=1)
    relevance: str = Field(..., min_length=1)


class RootCauseAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hypothesis: str = Field(..., min_length=1)
    confidence: float = Field(..., ge=0.0, le=1.0)
    confirmation_status: ConfirmationStatus
    supporting_evidence: list[EvidenceItem] = Field(default_factory=list)
    contradictory_evidence: list[EvidenceItem] = Field(default_factory=list)


class AnomalyItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    anomaly_id: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    severity: Severity
    service: str = Field(default="unknown")
    description: str = Field(..., min_length=1)
    count: int = Field(default=1, ge=1)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    source_file: str = Field(..., min_length=1)
    line_numbers: list[int] = Field(default_factory=list)
    detection_method: str = Field(default="deterministic_rule")


class TimelineEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: str = Field(..., min_length=1)
    service: str = Field(default="unknown")
    severity: Severity = Severity.UNKNOWN
    event: str = Field(..., min_length=1)
    source_file: str = Field(..., min_length=1)
    line_number: Optional[int] = Field(default=None, ge=1)
    correlation_id: Optional[str] = None


class RemediationStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: int = Field(..., ge=1)
    action: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    source_document: str = Field(..., min_length=1)
    source_section: str = Field(..., min_length=1)
    source_quote: str = Field(..., min_length=1)
    verification: str = Field(..., min_length=1)
    risk: RiskLevel = RiskLevel.LOW
    requires_human_approval: bool = True
    is_investigative_suggestion: bool = False


class SecurityWarning(BaseModel):
    model_config = ConfigDict(extra="forbid")

    warning_id: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    severity: Severity = Severity.HIGH
    source_file: str = Field(..., min_length=1)
    line_number: Optional[int] = Field(default=None, ge=1)
    description: str = Field(..., min_length=1)
    matched_pattern: str = Field(..., min_length=1)


class IncidentReport(BaseModel):
    """Fixed JSON contract returned by IncidentIQ analysis."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: Severity
    status: Status
    summary: str = Field(..., min_length=1)
    root_cause: RootCauseAnalysis
    affected_services: list[str] = Field(default_factory=list)
    anomalies: list[AnomalyItem] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    remediation: list[RemediationStep] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    security_warnings: list[SecurityWarning] = Field(default_factory=list)
    requires_human_approval: bool = True

    @field_validator("remediation")
    @classmethod
    def validate_step_numbers(cls, steps: list[RemediationStep]) -> list[RemediationStep]:
        for idx, step in enumerate(steps, start=1):
            if step.step != idx:
                step.step = idx
        return steps
