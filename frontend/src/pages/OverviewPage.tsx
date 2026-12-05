import { Activity, AlertOctagon, AlertTriangle, ArrowRight, PlusCircle, Server, ShieldAlert } from 'lucide-react'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import type { IncidentListResponse } from '../types/incident'

interface OverviewPageProps {
  data: IncidentListResponse | null
  loading: boolean
  onSelectIncident: (incidentId: string) => void
  onNavigateNew: () => void
}

const BAR_COLORS: Record<string, string> = {
  CRITICAL: '#f43f5e',
  HIGH: '#f97316',
  MEDIUM: '#f59e0b',
  LOW: '#38bdf8',
  UNKNOWN: '#64748b',
}

export function OverviewPage({ data, loading, onSelectIncident, onNavigateNew }: OverviewPageProps) {
  const stats = data?.stats ?? {
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
    severity_distribution: [],
    service_incidents: [],
  }
  const incidents = data?.incidents ?? []

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Operations Overview</h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time incident triage metrics computed from analyzed production incidents.
          </p>
        </div>
        <button
          type="button"
          onClick={onNavigateNew}
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-indigo-500"
        >
          <PlusCircle className="h-4 w-4" />
          New Incident Triage
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Total Analyzed Incidents"
          value={stats.total}
          icon={<Activity className="h-5 w-5 text-indigo-400" />}
          loading={loading}
        />
        <KpiCard
          label="Critical Incidents"
          value={stats.critical}
          icon={<AlertOctagon className="h-5 w-5 text-rose-400" />}
          accent="text-rose-400"
          loading={loading}
        />
        <KpiCard
          label="High Severity"
          value={stats.high}
          icon={<AlertTriangle className="h-5 w-5 text-orange-400" />}
          accent="text-orange-400"
          loading={loading}
        />
        <KpiCard
          label="Medium Severity"
          value={stats.medium}
          icon={<ShieldAlert className="h-5 w-5 text-amber-400" />}
          accent="text-amber-400"
          loading={loading}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Incident Severity Distribution
          </h2>
          {stats.severity_distribution.length === 0 ? (
            <EmptyBox message="No analyzed incidents yet. Upload logs to populate severity distribution." />
          ) : (
            <div className="mt-4 h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.severity_distribution}>
                  <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '0.5rem',
                      color: '#f8fafc',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {stats.severity_distribution.map((entry) => (
                      <Cell key={entry.severity} fill={BAR_COLORS[entry.severity] ?? '#6366f1'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Service Health Overview
          </h2>
          {stats.service_incidents.length === 0 ? (
            <EmptyBox message="No impacted services recorded yet." />
          ) : (
            <div className="mt-4 space-y-3">
              {stats.service_incidents.slice(0, 6).map((svc) => (
                <div
                  key={svc.service}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5"
                >
                  <div className="flex items-center gap-2.5">
                    <Server className="h-4 w-4 text-cyan-400" />
                    <span className="font-mono text-sm text-slate-200">{svc.service}</span>
                  </div>
                  <span className="rounded-md bg-rose-500/15 px-2.5 py-0.5 text-xs font-medium text-rose-300">
                    {svc.incidents} incident{svc.incidents > 1 ? 's' : ''}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Incident History */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          Recent Incident History
        </h2>
        {incidents.length === 0 ? (
          <EmptyBox message="No incident investigations stored yet." />
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
                  <th className="pb-3 pr-4">ID</th>
                  <th className="pb-3 pr-4">Title</th>
                  <th className="pb-3 pr-4">Severity</th>
                  <th className="pb-3 pr-4">Status</th>
                  <th className="pb-3 pr-4">Services</th>
                  <th className="pb-3 pr-4">Confidence</th>
                  <th className="pb-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {incidents.slice(0, 6).map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-mono text-xs text-indigo-300">{inc.incident_id}</td>
                    <td className="py-3 pr-4 font-medium text-slate-200">{inc.title}</td>
                    <td className="py-3 pr-4">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="py-3 pr-4">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-400">
                      {inc.affected_services.join(', ') || '—'}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                      {Math.round(inc.confidence * 100)}%
                    </td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onSelectIncident(inc.incident_id)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-indigo-400 hover:text-indigo-300"
                      >
                        Inspect <ArrowRight className="h-3.5 w-3.5" />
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

function KpiCard({
  label,
  value,
  icon,
  accent = 'text-slate-100',
  loading,
}: {
  label: string
  value: number
  icon: React.ReactNode
  accent?: string
  loading: boolean
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</span>
        {icon}
      </div>
      <div className={`mt-3 text-3xl font-bold ${accent}`}>{loading ? '—' : value}</div>
    </div>
  )
}

function EmptyBox({ message }: { message: string }) {
  return (
    <div className="mt-4 flex h-40 items-center justify-center rounded-lg border border-dashed border-slate-800 bg-slate-950/40 px-4 text-center text-sm text-slate-500">
      {message}
    </div>
  )
}
