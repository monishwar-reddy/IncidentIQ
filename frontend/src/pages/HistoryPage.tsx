import { ArrowRight, History, ShieldAlert } from 'lucide-react'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import type { IncidentSummaryItem } from '../types/incident'

interface HistoryPageProps {
  incidents: IncidentSummaryItem[]
  loading: boolean
  onSelectIncident: (incidentId: string) => void
}

export function HistoryPage({ incidents, loading, onSelectIncident }: HistoryPageProps) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Incident History</h1>
        <p className="mt-1 text-sm text-slate-400">
          Previously analyzed production incidents persisted in SQLite. Select any incident to inspect full evidence.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        {loading ? (
          <div className="py-12 text-center text-sm text-slate-400">Loading incident history...</div>
        ) : incidents.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-center text-sm text-slate-500">
            <History className="mb-2 h-7 w-7 text-slate-600" />
            No analyzed incidents stored yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
                  <th className="pb-3 pr-4">Incident ID</th>
                  <th className="pb-3 pr-4">Title</th>
                  <th className="pb-3 pr-4">Severity</th>
                  <th className="pb-3 pr-4">Status</th>
                  <th className="pb-3 pr-4">Anomalies</th>
                  <th className="pb-3 pr-4">Security</th>
                  <th className="pb-3 pr-4">Created</th>
                  <th className="pb-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {incidents.map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-mono text-xs text-indigo-300">{inc.incident_id}</td>
                    <td className="py-3 pr-4 font-medium text-slate-200">{inc.title}</td>
                    <td className="py-3 pr-4">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="py-3 pr-4">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300">{inc.anomaly_count}</td>
                    <td className="py-3 pr-4 text-xs">
                      {inc.security_warning_count > 0 ? (
                        <span className="inline-flex items-center gap-1 text-amber-300">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          {inc.security_warning_count}
                        </span>
                      ) : (
                        <span className="text-slate-500">0</span>
                      )}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-400">
                      {new Date(inc.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onSelectIncident(inc.incident_id)}
                        className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-indigo-600"
                      >
                        Open <ArrowRight className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
