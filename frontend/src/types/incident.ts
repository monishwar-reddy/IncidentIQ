export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN'
export type IncidentStatus = 'INVESTIGATING' | 'IDENTIFIED' | 'INSUFFICIENT_EVIDENCE'
export type ConfirmationStatus = 'CONFIRMED' | 'PROBABLE' | 'UNCONFIRMED'
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface DemoScenarioSummary {
  id: string
  title: string
  description: string
}

export interface DemoScenario {
  id: string
  title: string
  description: string
  log_filename: string
  logs: string
  runbooks: { filename: string; content: string }[]
}

export interface EvidenceItem {
  source_file: string
  line_number?: number | null
  service: string
  timestamp?: string | null
  excerpt: string
  relevance: string
}

export interface RootCauseAnalysis {
  hypothesis: string
  confidence: number
  confirmation_status: ConfirmationStatus
  supporting_evidence: EvidenceItem[]
  contradictory_evidence: EvidenceItem[]
}

export interface AnomalyItem {
  anomaly_id: string
  category: string
  severity: Severity
  service: string
  description: string
  count: number
  first_seen?: string | null
  last_seen?: string | null
  source_file: string
  line_numbers: number[]
  detection_method: string
}

export interface TimelineEvent {
  timestamp: string
  service: string
  severity: Severity
  event: string
  source_file: string
  line_number?: number | null
  correlation_id?: string | null
}

export interface RemediationStep {
  step: number
  action: string
  reason: string
  source_document: string
  source_section: string
  source_quote: string
  verification: string
  risk: RiskLevel
  requires_human_approval: boolean
  is_investigative_suggestion?: boolean
}

export interface SecurityWarning {
  warning_id: string
  category: string
  severity: Severity
  source_file: string
  line_number?: number | null
  description: string
  matched_pattern: string
}

export interface IncidentReport {
  incident_id: string
  title: string
  severity: Severity
  status: IncidentStatus
  summary: string
  root_cause: RootCauseAnalysis
  affected_services: string[]
  anomalies: AnomalyItem[]
  timeline: TimelineEvent[]
  remediation: RemediationStep[]
  uncertainties: string[]
  security_warnings: SecurityWarning[]
  requires_human_approval: boolean
}

export interface RelevantLogEntry {
  source_file: string
  line_number: number
  timestamp?: string | null
  level: string
  severity: Severity
  service: string
  message: string
  exception_type?: string | null
  stack_trace: string[]
  request_id?: string | null
  correlation_id?: string | null
}

export interface IncidentDetail {
  incident_id: string
  created_at: string
  source_files: string[]
  parsed_log_count: number
  filtered_noise_count: number
  relevant_logs: RelevantLogEntry[]
  report: IncidentReport
}

export interface IncidentSummaryItem {
  incident_id: string
  title: string
  severity: Severity
  status: IncidentStatus
  confidence: number
  affected_services: string[]
  anomaly_count: number
  security_warning_count: number
  created_at: string
}

export interface IncidentListResponse {
  incidents: IncidentSummaryItem[]
  stats: {
    total: number
    critical: number
    high: number
    medium: number
    low: number
    unknown: number
    severity_distribution: Array<{ severity: string; count: number }>
    service_incidents: Array<{ service: string; incidents: number }>
  }
}

export interface RunbookMeta {
  document_id: string
  filename: string
  section_count: number
  chunk_count: number
  indexing_status: string
  uploaded_at: string
  security_warnings: SecurityWarning[]
}

export interface RetrievedChunk {
  chunk_id: string
  document_id: string
  document_name: string
  section_heading: string
  content: string
  source_location: string
  score: number
  semantic_score: number
  keyword_score: number
}

export interface LogUploadResponse {
  batch_id: string
  files: Array<{
    file_id: string
    filename: string
    size_bytes: number
    line_count: number
    security_warnings: SecurityWarning[]
  }>
  total_lines: number
  security_warnings: SecurityWarning[]
}

export interface HealthResponse {
  status: string
  version: string
  llm_provider: string
  llm_configured: boolean
  embedding_provider: string
  runbook_count: number
  incident_count: number
}
