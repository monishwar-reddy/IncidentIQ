import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  BookOpen,
  Braces,
  CheckSquare,
  FileSearch,
  History,
  LayoutDashboard,
  Menu,
  PlusCircle,
  Shield,
  X,
} from 'lucide-react'
import { HistoryPage } from './pages/HistoryPage'
import { InvestigationPage } from './pages/InvestigationPage'
import { JsonReportPage } from './pages/JsonReportPage'
import { NewIncidentPage } from './pages/NewIncidentPage'
import { OverviewPage } from './pages/OverviewPage'
import { RemediationPage } from './pages/RemediationPage'
import { RunbooksPage } from './pages/RunbooksPage'
import { api } from './services/api'
import type { HealthResponse, IncidentDetail, IncidentListResponse, RunbookMeta } from './types/incident'

type PageId =
  | 'overview'
  | 'new-incident'
  | 'runbooks'
  | 'investigation'
  | 'remediation'
  | 'json-report'
  | 'history'

const NAV_ITEMS: Array<{ id: PageId; label: string; icon: React.ReactNode }> = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard className="h-4 w-4" /> },
  { id: 'new-incident', label: 'New Incident', icon: <PlusCircle className="h-4 w-4" /> },
  { id: 'runbooks', label: 'Runbooks KB', icon: <BookOpen className="h-4 w-4" /> },
  { id: 'investigation', label: 'Investigation', icon: <FileSearch className="h-4 w-4" /> },
  { id: 'remediation', label: 'Remediation', icon: <CheckSquare className="h-4 w-4" /> },
  { id: 'json-report', label: 'JSON Report', icon: <Braces className="h-4 w-4" /> },
  { id: 'history', label: 'Incident History', icon: <History className="h-4 w-4" /> },
]

export function App() {
  const [page, setPage] = useState<PageId>('overview')
  const [mobileOpen, setMobileOpen] = useState(false)
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [incidentList, setIncidentList] = useState<IncidentListResponse | null>(null)
  const [runbooks, setRunbooks] = useState<RunbookMeta[]>([])
  const [activeIncident, setActiveIncident] = useState<IncidentDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [apiError, setApiError] = useState<string | null>(null)

  const refreshAll = useCallback(async () => {
    setLoading(true)
    setApiError(null)
    try {
      const [h, inc, rbs] = await Promise.all([
        api.getHealth(),
        api.listIncidents(),
        api.listRunbooks(),
      ])
      setHealth(h)
      setIncidentList(inc)
      setRunbooks(rbs)
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Unable to reach IncidentIQ API')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refreshAll()
  }, [refreshAll])

  async function handleSelectIncident(incidentId: string) {
    try {
      const detail = await api.getIncident(incidentId)
      setActiveIncident(detail)
      setPage('investigation')
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to load incident details.')
    }
  }

  function handleIncidentAnalyzed(detail: IncidentDetail) {
    setActiveIncident(detail)
    refreshAll()
    setPage('investigation')
  }

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 transform border-r border-slate-800 bg-slate-950/95 transition-transform lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800 px-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600/20 text-indigo-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-slate-100">IncidentIQ</div>
              <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                AI Incident Triage
              </div>
            </div>
          </div>
          <button
            type="button"
            className="text-slate-400 lg:hidden"
            onClick={() => setMobileOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const active = page === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setPage(item.id)
                  setMobileOpen(false)
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  active
                    ? 'bg-indigo-600/20 text-indigo-300'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="absolute bottom-0 left-0 right-0 border-t border-slate-800 p-4 text-xs">
          <div className="flex items-center justify-between text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <Activity className={`h-3.5 w-3.5 ${health ? 'text-emerald-400' : 'text-rose-400'}`} />
              Backend API
            </span>
            <span className="font-mono text-slate-300">{health ? 'ONLINE' : 'OFFLINE'}</span>
          </div>
          {health && (
            <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-500">
              <span>Gemini Key</span>
              <span className={health.llm_configured ? 'text-emerald-400' : 'text-amber-400'}>
                {health.llm_configured ? 'Configured' : 'Not Set'}
              </span>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-slate-950/80 px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-slate-400 hover:bg-slate-900 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            {activeIncident ? (
              <div className="text-xs text-slate-400">
                Active Incident:{' '}
                <span className="font-mono font-semibold text-indigo-300">
                  {activeIncident.incident_id}
                </span>{' '}
                <span className="hidden sm:inline">— {activeIncident.report.title}</span>
              </div>
            ) : (
              <div className="text-xs text-slate-500">No active incident selected</div>
            )}
          </div>

          <button
            type="button"
            onClick={refreshAll}
            className="rounded-md border border-slate-800 bg-slate-900 px-3 py-1 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            Refresh
          </button>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">
          {apiError && (
            <div className="mb-6 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200">
              API Notice: {apiError} (Ensure FastAPI backend is running on port 8000.)
            </div>
          )}

          {page === 'overview' && (
            <OverviewPage
              data={incidentList}
              loading={loading}
              onSelectIncident={handleSelectIncident}
              onNavigateNew={() => setPage('new-incident')}
            />
          )}
          {page === 'new-incident' && (
            <NewIncidentPage
              onIncidentAnalyzed={handleIncidentAnalyzed}
              onRunbooksUpdated={refreshAll}
            />
          )}
          {page === 'runbooks' && <RunbooksPage runbooks={runbooks} onRefresh={refreshAll} />}
          {page === 'investigation' && <InvestigationPage incident={activeIncident} />}
          {page === 'remediation' && <RemediationPage incident={activeIncident} />}
          {page === 'json-report' && <JsonReportPage incident={activeIncident} />}
          {page === 'history' && (
            <HistoryPage
              incidents={incidentList?.incidents ?? []}
              loading={loading}
              onSelectIncident={handleSelectIncident}
            />
          )}
        </main>
      </div>
    </div>
  )
}

export default App
