import { AlertTriangle, CheckCircle2, Clock, FileWarning, HelpCircle, Server, ShieldAlert, XCircle } from 'lucide-react'
import { ConfirmationBadge, ConfidenceMeter, SeverityBadge, StatusBadge } from '../components/Badges'
import type { IncidentDetail } from '../types/incident'

export function InvestigationPage({ incident }: { incident: IncidentDetail | null }) {
  if (!incident) {
    return (
      <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center">
        <p className="text-sm text-slate-400">
          No incident selected. Run a new triage or select a report from Incident History.
        </p>
      </div>
    )
  }

  const { report } = incident

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-xs font-semibold text-indigo-400">{report.incident_id}</span>
              <SeverityBadge severity={report.severity} />
              <StatusBadge status={report.status} />
            </div>
            <h1 className="mt-2 text-xl font-semibold text-slate-100">{report.title}</h1>
            <p className="mt-1.5 text-sm text-slate-300">{report.summary}</p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3 text-xs">
            <div className="text-slate-400">Root Cause Confidence</div>
            <div className="mt-1.5">
              <ConfidenceMeter value={report.root_cause.confidence} />
            </div>
            <div className="mt-2">
              <ConfirmationBadge status={report.root_cause.confirmation_status} />
            </div>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-4 border-t border-slate-800 pt-3 text-xs text-slate-400">
          <span>Parsed events: {incident.parsed_log_count}</span>
          <span>Noise filtered: {incident.filtered_noise_count}</span>
          <span>Sources: {incident.source_files.join(', ')}</span>
        </div>
      </div>

      {/* Security Warnings */}
      {report.security_warnings.length > 0 && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-amber-200">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            Adversarial Prompt Injection Warnings ({report.security_warnings.length})
          </div>
          <ul className="mt-2 space-y-1.5 text-xs text-amber-100/90">
            {report.security_warnings.map((w) => (
              <li key={w.warning_id} className="font-mono">
                [{w.source_file}:{w.line_number ?? '?'}] ({w.category}) {w.description} — matched: "{w.matched_pattern}"
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Probable Root Cause + Affected Services */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Probable Root Cause
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-slate-100">{report.root_cause.hypothesis}</p>

          {report.uncertainties.length > 0 && (
            <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase text-amber-300">
                <HelpCircle className="h-3.5 w-3.5" />
                Missing Information & Uncertainties
              </div>
              <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-slate-300">
                {report.uncertainties.map((u, i) => (
                  <li key={i}>{u}</li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Affected Services ({report.affected_services.length})
          </h2>
          <div className="mt-3 flex flex-wrap gap-2">
            {report.affected_services.length === 0 ? (
              <span className="text-xs text-slate-500">None identified</span>
            ) : (
              report.affected_services.map((svc) => (
                <span
                  key={svc}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-xs text-cyan-300"
                >
                  <Server className="h-3.5 w-3.5" />
                  {svc}
                </span>
              ))
            )}
          </div>

          <h3 className="mt-5 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Detected Anomalies ({report.anomalies.length})
          </h3>
          <div className="mt-2 space-y-2">
            {report.anomalies.slice(0, 6).map((a) => (
              <div key={a.anomaly_id} className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-slate-200">{a.category}</span>
                  <SeverityBadge severity={a.severity} />
                </div>
                <p className="mt-1 text-slate-400">{a.description}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Supporting & Contradictory Evidence */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            Supporting Evidence ({report.root_cause.supporting_evidence.length})
          </div>
          <div className="mt-3 space-y-3">
            {report.root_cause.supporting_evidence.map((ev, i) => (
              <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                <div className="flex items-center justify-between font-mono text-indigo-300">
                  <span>
                    {ev.source_file}:{ev.line_number ?? '?'} ({ev.service})
                  </span>
                  <span className="text-slate-500">{ev.timestamp ?? ''}</span>
                </div>
                <p className="mt-1.5 font-mono text-slate-200">{ev.excerpt}</p>
                <p className="mt-1 text-slate-400">{ev.relevance}</p>
              </div>
            ))}
            {report.root_cause.supporting_evidence.length === 0 && (
              <p className="text-xs text-slate-500">No supporting evidence recorded.</p>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-amber-300">
            <XCircle className="h-4 w-4" />
            Contradictory Evidence ({report.root_cause.contradictory_evidence.length})
          </div>
          <div className="mt-3 space-y-3">
            {report.root_cause.contradictory_evidence.map((ev, i) => (
              <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                <div className="flex items-center justify-between font-mono text-amber-300">
                  <span>
                    {ev.source_file}:{ev.line_number ?? '?'} ({ev.service})
                  </span>
                  <span className="text-slate-500">{ev.timestamp ?? ''}</span>
                </div>
                <p className="mt-1.5 font-mono text-slate-200">{ev.excerpt}</p>
                <p className="mt-1 text-slate-400">{ev.relevance}</p>
              </div>
            ))}
            {report.root_cause.contradictory_evidence.length === 0 && (
              <p className="text-xs text-slate-500">No contradictory evidence observed.</p>
            )}
          </div>
        </div>
      </div>

      {/* Evidence Timeline */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-300">
          <Clock className="h-4 w-4 text-cyan-400" />
          Evidence Timeline ({report.timeline.length})
        </div>
        <div className="mt-4 space-y-2.5">
          {report.timeline.map((item, idx) => (
            <div
              key={idx}
              className="flex flex-col gap-1 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono text-slate-400">{item.timestamp}</span>
                <SeverityBadge severity={item.severity} />
                <span className="font-mono text-cyan-300">{item.service}</span>
                <span className="text-slate-200">{item.event}</span>
              </div>
              <span className="font-mono text-slate-500">
                {item.source_file}:{item.line_number ?? '?'}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Relevant Logs */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-300">
          <FileWarning className="h-4 w-4 text-orange-400" />
          Relevant Log Lines ({incident.relevant_logs.length})
        </div>
        <div className="mt-3 max-h-80 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs">
          {incident.relevant_logs.map((log, i) => (
            <div key={i} className="border-b border-slate-900 py-1.5 last:border-0">
              <span className="text-slate-500">
                [{log.source_file}:L{log.line_number}]
              </span>{' '}
              <span className="text-cyan-400">[{log.service}]</span>{' '}
              <span
                className={
                  log.severity === 'CRITICAL'
                    ? 'text-rose-400'
                    : log.severity === 'HIGH'
                      ? 'text-orange-300'
                      : 'text-slate-300'
                }
              >
                {log.level}
              </span>{' '}
              <span className="text-slate-200">{log.message}</span>
            </div>
          ))}
          {incident.relevant_logs.length === 0 && (
            <div className="flex items-center gap-2 text-slate-500">
              <AlertTriangle className="h-4 w-4" /> No relevant error/warning lines extracted.
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
