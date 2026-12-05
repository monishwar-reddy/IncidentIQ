import type { ConfirmationStatus, IncidentStatus, RiskLevel, Severity } from '../types/incident'

const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  UNKNOWN: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
}

const STATUS_STYLES: Record<IncidentStatus, string> = {
  IDENTIFIED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  INVESTIGATING: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  INSUFFICIENT_EVIDENCE: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
}

const CONFIRM_STYLES: Record<ConfirmationStatus, string> = {
  CONFIRMED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  PROBABLE: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
  UNCONFIRMED: 'bg-slate-600/20 text-slate-300 border-slate-500/40',
}

const RISK_STYLES: Record<RiskLevel, string> = {
  CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  LOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  )
}

export function StatusBadge({ status }: { status: IncidentStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[status]}`}
    >
      {status}
    </span>
  )
}

export function ConfirmationBadge({ status }: { status: ConfirmationStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${CONFIRM_STYLES[status]}`}
    >
      {status}
    </span>
  )
}

export function RiskBadge({ risk }: { risk: RiskLevel }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold ${RISK_STYLES[risk]}`}
    >
      RISK: {risk}
    </span>
  )
}

export function ConfidenceMeter({ value }: { value: number }) {
  const pct = Math.round(Math.max(0, Math.min(1, value)) * 100)
  const color =
    pct >= 80 ? 'bg-emerald-500' : pct >= 55 ? 'bg-amber-500' : 'bg-rose-500'
  return (
    <div className="flex items-center gap-3">
      <div className="h-2 w-28 overflow-hidden rounded-full bg-slate-800">
        <div className={`h-full ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs font-semibold text-slate-200">{pct}%</span>
    </div>
  )
}
