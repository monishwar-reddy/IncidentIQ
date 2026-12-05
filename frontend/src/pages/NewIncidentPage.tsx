import { useEffect, useState } from 'react'
import { AlertCircle, BookOpen, CheckCircle2, FileText, Loader2, Play, ShieldAlert, Upload } from 'lucide-react'
import { api } from '../services/api'
import type { DemoScenarioSummary, IncidentDetail, LogUploadResponse, RunbookMeta } from '../types/incident'

interface NewIncidentPageProps {
  onIncidentAnalyzed: (detail: IncidentDetail) => void
  onRunbooksUpdated: () => void
}

export function NewIncidentPage({ onIncidentAnalyzed, onRunbooksUpdated }: NewIncidentPageProps) {
  const [logFiles, setLogFiles] = useState<File[]>([])
  const [runbookFiles, setRunbookFiles] = useState<File[]>([])
  const [inlineLogs, setInlineLogs] = useState('')
  const [incidentTitle, setIncidentTitle] = useState('')
  const [useRunbooks, setUseRunbooks] = useState(true)
  const [topK, setTopK] = useState(6)
  const [demoScenarios, setDemoScenarios] = useState<DemoScenarioSummary[]>([])
  const [selectedDemoScenario, setSelectedDemoScenario] = useState('')
  const [loadingDemo, setLoadingDemo] = useState(false)
  const [fileInputKey, setFileInputKey] = useState(0)

  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [uploadResult, setUploadResult] = useState<LogUploadResponse | null>(null)
  const [uploadedRunbooks, setUploadedRunbooks] = useState<RunbookMeta[]>([])
  const [running, setRunning] = useState(false)

  useEffect(() => {
    let active = true
    api.listDemoScenarios()
      .then((scenarios) => {
        if (active) setDemoScenarios(scenarios)
      })
      .catch(() => {
        if (active) setDemoScenarios([])
      })
    return () => {
      active = false
    }
  }, [])

  async function handleLoadDemoScenario() {
    if (!selectedDemoScenario) return
    setLoadingDemo(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const sample = await api.getDemoScenario(selectedDemoScenario)
      setIncidentTitle(sample.title)
      setInlineLogs('')
      setLogFiles([new File([sample.logs], sample.log_filename, { type: 'text/plain' })])
      setRunbookFiles(
        sample.runbooks.map((runbook) => new File([runbook.content], runbook.filename, { type: 'text/markdown' })),
      )
      setFileInputKey((key) => key + 1)
      setStatusMsg(`Loaded ${sample.log_filename} and ${sample.runbooks.length} sample runbook(s).`)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Demo sample could not be loaded.')
    } finally {
      setLoadingDemo(false)
    }
  }

  async function handleRunAnalysis(e: React.FormEvent) {
    e.preventDefault()
    setErrorMsg(null)
    setStatusMsg(null)

    if (logFiles.length === 0 && !inlineLogs.trim()) {
      setErrorMsg('Please upload at least one log file (.log, .txt, .json) or paste raw logs.')
      return
    }

    setRunning(true)
    try {
      if (runbookFiles.length > 0) {
        setStatusMsg(`Indexing ${runbookFiles.length} runbook(s) into knowledge base...`)
        const rbRes = await api.uploadRunbooks(runbookFiles)
        setUploadedRunbooks(rbRes.runbooks)
        onRunbooksUpdated()
      }

      let batchId: string | undefined
      if (logFiles.length > 0) {
        setStatusMsg(`Validating & uploading ${logFiles.length} log file(s)...`)
        const upRes = await api.uploadLogs(logFiles)
        setUploadResult(upRes)
        batchId = upRes.batch_id
      }

      setStatusMsg('Running preprocessing, anomaly detection, RAG retrieval, and multi-hop RCA...')
      const detail = await api.analyzeIncident({
        batch_id: batchId,
        inline_logs: inlineLogs.trim() || undefined,
        incident_title: incidentTitle.trim() || undefined,
        use_runbooks: useRunbooks,
        top_k_runbooks: topK,
      })
      setStatusMsg(`Analysis complete: ${detail.incident_id}`)
      onIncidentAnalyzed(detail)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Incident analysis failed.')
      setStatusMsg(null)
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">New Incident Triage</h1>
        <p className="mt-1 text-sm text-slate-400">
          Upload noisy multi-service production logs and Markdown runbooks for evidence-grounded root cause analysis.
        </p>
      </div>

      {errorMsg && (
        <div className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold">Validation / Processing Error</p>
            <p className="mt-0.5 text-rose-300">{errorMsg}</p>
          </div>
        </div>
      )}

      {statusMsg && (
        <div className="flex items-center gap-3 rounded-xl border border-indigo-500/40 bg-indigo-500/10 p-4 text-sm text-indigo-200">
          {running ? (
            <Loader2 className="h-5 w-5 animate-spin text-indigo-400" />
          ) : (
            <CheckCircle2 className="h-5 w-5 text-emerald-400" />
          )}
          <span>{statusMsg}</span>
        </div>
      )}

      <form onSubmit={handleRunAnalysis} className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Left 2 columns: Logs & Runbooks */}
        <div className="space-y-6 lg:col-span-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-indigo-400" />
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                1. Production Logs (.log, .txt, .json)
              </h2>
            </div>

            <div className="mt-4">
              <label htmlFor="demo-scenario" className="block text-xs font-medium text-slate-400">
                Try a synthetic scenario
              </label>
              <div className="mt-1.5 flex flex-col gap-2 sm:flex-row">
                <select
                  id="demo-scenario"
                  value={selectedDemoScenario}
                  onChange={(e) => setSelectedDemoScenario(e.target.value)}
                  className="min-w-0 flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="">Select a sample</option>
                  {demoScenarios.map((scenario) => (
                    <option key={scenario.id} value={scenario.id}>
                      {scenario.title}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={handleLoadDemoScenario}
                  disabled={!selectedDemoScenario || loadingDemo || running}
                  className="flex shrink-0 items-center justify-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-2 text-sm font-medium text-indigo-200 transition hover:bg-indigo-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {loadingDemo ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileText className="h-4 w-4" />}
                  {loadingDemo ? 'Loading...' : 'Load sample'}
                </button>
              </div>
              <p className="mt-2 text-xs text-slate-500">
                Live analysis requires a Gemini API key configured by the service operator.
              </p>
            </div>

            <label className="mt-4 flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/60 px-6 py-8 text-center transition hover:border-indigo-500/60">
              <Upload className="h-7 w-7 text-slate-400" />
              <span className="mt-2 text-sm font-medium text-slate-200">
                Select one or more log files
              </span>
              <span className="mt-1 text-xs text-slate-500">
                Supports plain logs, syslog, JSON/JSONL. Max 5 MB per file. Treated as untrusted data.
              </span>
              <input
                key={`logs-${fileInputKey}`}
                type="file"
                multiple
                accept=".log,.txt,.json"
                className="hidden"
                onChange={(e) => setLogFiles(Array.from(e.target.files ?? []))}
              />
            </label>

            {logFiles.length > 0 && (
              <ul className="mt-3 space-y-1.5 text-xs text-slate-300">
                {logFiles.map((f) => (
                  <li
                    key={`${f.name}-${f.size}`}
                    className="flex items-center justify-between rounded-md bg-slate-950 px-3 py-1.5 font-mono"
                  >
                    <span>{f.name}</span>
                    <span className="text-slate-500">{(f.size / 1024).toFixed(1)} KB</span>
                  </li>
                ))}
              </ul>
            )}

            <div className="mt-4">
              <label className="block text-xs font-medium text-slate-400">
                Or Paste Raw Log Excerpts (optional)
              </label>
              <textarea
                rows={6}
                value={inlineLogs}
                onChange={(e) => setInlineLogs(e.target.value)}
                placeholder="2026-12-05T14:01:12Z CRITICAL [db-service] Connection pool exhausted..."
                className="mt-1.5 w-full rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200 placeholder-slate-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex items-center gap-2">
              <BookOpen className="h-4 w-4 text-cyan-400" />
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                2. Markdown Runbooks (.md, optional if already indexed)
              </h2>
            </div>

            <label className="mt-4 flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/60 px-6 py-6 text-center transition hover:border-cyan-500/60">
              <Upload className="h-6 w-6 text-slate-400" />
              <span className="mt-2 text-sm font-medium text-slate-200">
                Upload Markdown runbooks to index
              </span>
              <span className="mt-1 text-xs text-slate-500">
                Sections are chunked and embedded into ChromaDB with verbatim source citations.
              </span>
              <input
                key={`runbooks-${fileInputKey}`}
                type="file"
                multiple
                accept=".md"
                className="hidden"
                onChange={(e) => setRunbookFiles(Array.from(e.target.files ?? []))}
              />
            </label>

            {runbookFiles.length > 0 && (
              <ul className="mt-3 space-y-1.5 text-xs text-slate-300">
                {runbookFiles.map((f) => (
                  <li
                    key={`${f.name}-${f.size}`}
                    className="flex items-center justify-between rounded-md bg-slate-950 px-3 py-1.5 font-mono"
                  >
                    <span>{f.name}</span>
                    <span className="text-slate-500">{(f.size / 1024).toFixed(1)} KB</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        {/* Right column: Options & Execution */}
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              3. Analysis Options
            </h2>

            <div className="mt-4 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-400">
                  Incident Title Hint (optional)
                </label>
                <input
                  type="text"
                  value={incidentTitle}
                  onChange={(e) => setIncidentTitle(e.target.value)}
                  placeholder="e.g. Checkout latency & auth failures"
                  className="mt-1.5 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-200 placeholder-slate-600 focus:border-indigo-500 focus:outline-none"
                />
              </div>

              <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-sm">
                <span className="text-slate-300">Retrieve Runbook Context (RAG)</span>
                <input
                  type="checkbox"
                  checked={useRunbooks}
                  onChange={(e) => setUseRunbooks(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
              </label>

              <div>
                <label className="flex items-center justify-between text-xs font-medium text-slate-400">
                  <span>Top-K Runbook Sections</span>
                  <span className="font-mono text-slate-200">{topK}</span>
                </label>
                <input
                  type="range"
                  min={2}
                  max={12}
                  value={topK}
                  onChange={(e) => setTopK(Number(e.target.value))}
                  className="mt-2 w-full accent-indigo-500"
                />
              </div>

              <button
                type="submit"
                disabled={running}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                {running ? 'Investigating...' : 'Start Incident Analysis'}
              </button>
            </div>
          </div>

          {(uploadResult?.security_warnings.length || uploadedRunbooks.some((r) => r.security_warnings.length > 0)) ? (
            <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-200">
              <div className="flex items-center gap-2 font-semibold">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                Prompt Injection Warnings Detected
              </div>
              <p className="mt-1 text-amber-300/90">
                Suspicious instructions inside uploaded files were isolated and flagged as data only.
              </p>
            </div>
          ) : null}
        </div>
      </form>
    </div>
  )
}
