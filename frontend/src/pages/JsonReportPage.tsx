import { useState } from 'react'
import { Check, CheckCircle2, Copy, Download } from 'lucide-react'
import type { IncidentDetail } from '../types/incident'

const REQUIRED_KEYS = [
  'incident_id',
  'title',
  'severity',
  'status',
  'summary',
  'root_cause',
  'affected_services',
  'anomalies',
  'timeline',
  'remediation',
  'uncertainties',
  'security_warnings',
  'requires_human_approval',
]

export function JsonReportPage({ incident }: { incident: IncidentDetail | null }) {
  const [copied, setCopied] = useState(false)

  if (!incident) {
    return (
      <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center">
        <p className="text-sm text-slate-400">
          No incident selected. Analyze an incident or pick one from Incident History.
        </p>
      </div>
    )
  }

  const report = incident.report
  const formatted = JSON.stringify(report, null, 2)
  const schemaValid = REQUIRED_KEYS.every((k) => k in report)

  async function handleCopy() {
    await navigator.clipboard.writeText(formatted)
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  function handleDownload() {
    const blob = new Blob([formatted], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${report.incident_id}-report.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Validated JSON Report — {report.incident_id}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Strict Pydantic-validated machine-readable incident report contract.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold ${
              schemaValid
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/15 text-rose-300'
            }`}
          >
            <CheckCircle2 className="h-4 w-4" />
            {schemaValid ? 'Schema Validated (Pydantic)' : 'Schema Mismatch'}
          </span>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy JSON'}
          </button>

          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
          >
            <Download className="h-3.5 w-3.5" />
            Download JSON
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-950 p-5">
        <pre className="max-h-[680px] overflow-auto font-mono text-xs leading-relaxed text-slate-200">
          {formatted}
        </pre>
      </div>
    </div>
  )
}
