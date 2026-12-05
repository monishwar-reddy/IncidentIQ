import { useState } from 'react'
import { BookOpen, CheckSquare, ShieldCheck, Square, Wrench } from 'lucide-react'
import { RiskBadge } from '../components/Badges'
import type { IncidentDetail } from '../types/incident'

export function RemediationPage({ incident }: { incident: IncidentDetail | null }) {
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({})

  if (!incident) {
    return (
      <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center">
        <p className="text-sm text-slate-400">
          No incident selected. Analyze an incident or pick one from Incident History.
        </p>
      </div>
    )
  }

  const { report } = incident

  function toggleStep(stepNum: number) {
    setCheckedSteps((prev) => ({ ...prev, [stepNum]: !prev[stepNum] }))
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Remediation Checklist — {report.incident_id}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Every action is verified against retrieved runbook text or explicitly flagged as an investigative suggestion.
          </p>
        </div>

        <div className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-200">
          <ShieldCheck className="h-4 w-4 text-amber-400" />
          Human Approval Required: {report.requires_human_approval ? 'YES' : 'NO'}
        </div>
      </div>

      {report.remediation.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
          No remediation steps were generated for this incident (check uncertainties / missing evidence).
        </div>
      ) : (
        <div className="space-y-4">
          {report.remediation.map((step) => {
            const done = Boolean(checkedSteps[step.step])
            return (
              <div
                key={step.step}
                className={`rounded-xl border p-5 transition ${
                  done
                    ? 'border-emerald-500/40 bg-emerald-950/20'
                    : 'border-slate-800 bg-slate-900/70'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <button
                    type="button"
                    onClick={() => toggleStep(step.step)}
                    className="flex items-start gap-3 text-left"
                  >
                    {done ? (
                      <CheckSquare className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
                    ) : (
                      <Square className="mt-0.5 h-5 w-5 shrink-0 text-slate-500" />
                    )}
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-indigo-400">
                          STEP {step.step}
                        </span>
                        <RiskBadge risk={step.risk} />
                        {step.is_investigative_suggestion ? (
                          <span className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-300">
                            Investigative Suggestion (No Runbook Match)
                          </span>
                        ) : (
                          <span className="rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 text-xs font-medium text-cyan-300">
                            Runbook Grounded
                          </span>
                        )}
                      </div>
                      <h3 className={`mt-1.5 text-base font-semibold ${done ? 'line-through text-slate-400' : 'text-slate-100'}`}>
                        {step.action}
                      </h3>
                      <p className="mt-1 text-sm text-slate-300">{step.reason}</p>
                    </div>
                  </button>

                  <span
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                      step.requires_human_approval
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                        : 'border-slate-700 bg-slate-950 text-slate-300'
                    }`}
                  >
                    {step.requires_human_approval ? 'Requires Human Approval' : 'Read-Only Verification'}
                  </span>
                </div>

                {/* Citation & Quotation */}
                <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
                  <div className="flex items-center gap-2 font-mono text-cyan-300">
                    <BookOpen className="h-3.5 w-3.5" />
                    <span>
                      {step.source_document} — {step.source_section}
                    </span>
                  </div>
                  <blockquote className="mt-2 border-l-2 border-cyan-500/50 pl-3 font-mono text-slate-300">
                    "{step.source_quote}"
                  </blockquote>
                </div>

                {/* Verification */}
                <div className="mt-3 flex items-start gap-2 text-xs text-slate-300">
                  <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span>
                    <strong className="text-slate-200">Verification:</strong> {step.verification}
                  </span>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
