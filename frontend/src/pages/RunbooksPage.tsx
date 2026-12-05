import { useState } from 'react'
import { BookOpen, Search, ShieldAlert, Trash2, Upload } from 'lucide-react'
import { api } from '../services/api'
import type { RetrievedChunk, RunbookMeta } from '../types/incident'

interface RunbooksPageProps {
  runbooks: RunbookMeta[]
  onRefresh: () => void
}

export function RunbooksPage({ runbooks, onRefresh }: RunbooksPageProps) {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<RetrievedChunk[]>([])
  const [searching, setSearching] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? [])
    if (files.length === 0) return
    setError(null)
    setUploading(true)
    try {
      await api.uploadRunbooks(files)
      onRefresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to upload runbooks.')
    } finally {
      setUploading(false)
      e.target.value = ''
    }
  }

  async function handleDelete(documentId: string) {
    setError(null)
    try {
      await api.deleteRunbook(documentId)
      onRefresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete runbook.')
    }
  }

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault()
    if (!query.trim()) return
    setError(null)
    setSearching(true)
    try {
      const res = await api.searchRunbooks(query.trim(), 5)
      setResults(res.results)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Search failed.')
    } finally {
      setSearching(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Runbook Knowledge Base
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Indexed Markdown troubleshooting documents stored in ChromaDB + SQLite for grounded RAG retrieval.
          </p>
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-indigo-500">
          <Upload className="h-4 w-4" />
          {uploading ? 'Indexing...' : 'Upload Runbooks (.md)'}
          <input type="file" multiple accept=".md" className="hidden" onChange={handleUpload} />
        </label>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-sm text-rose-200">
          {error}
        </div>
      )}

      {/* Indexed Runbooks Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          Indexed Documents ({runbooks.length})
        </h2>
        {runbooks.length === 0 ? (
          <div className="mt-4 rounded-lg border border-dashed border-slate-800 py-10 text-center text-sm text-slate-500">
            No Markdown runbooks uploaded yet. Upload runbooks to enable grounded remediation citations.
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
                  <th className="pb-3 pr-4">Document Name</th>
                  <th className="pb-3 pr-4">Sections</th>
                  <th className="pb-3 pr-4">Chunks</th>
                  <th className="pb-3 pr-4">Status</th>
                  <th className="pb-3 pr-4">Security</th>
                  <th className="pb-3 text-right">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {runbooks.map((rb) => (
                  <tr key={rb.document_id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-mono text-xs text-slate-200">
                      <span className="inline-flex items-center gap-2">
                        <BookOpen className="h-4 w-4 text-cyan-400" />
                        {rb.filename}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-slate-300">{rb.section_count}</td>
                    <td className="py-3 pr-4 text-slate-300">{rb.chunk_count}</td>
                    <td className="py-3 pr-4">
                      <span className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-300">
                        {rb.indexing_status}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-xs">
                      {rb.security_warnings.length > 0 ? (
                        <span className="inline-flex items-center gap-1 text-amber-300">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          {rb.security_warnings.length} warning(s)
                        </span>
                      ) : (
                        <span className="text-slate-500">Clean</span>
                      )}
                    </td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleDelete(rb.document_id)}
                        className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-rose-400 hover:bg-rose-500/10"
                      >
                        <Trash2 className="h-3.5 w-3.5" /> Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Retrieval Test Interface */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          Retrieval Test Interface (Semantic + Keyword Hybrid)
        </h2>
        <form onSubmit={handleSearch} className="mt-4 flex gap-3">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="e.g. HikariPool connection pool exhausted pg_stat_activity"
            className="flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2 text-sm text-slate-200 placeholder-slate-600 focus:border-indigo-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={searching}
            className="inline-flex items-center gap-2 rounded-lg bg-slate-800 px-4 py-2 text-sm font-medium text-slate-100 hover:bg-slate-700"
          >
            <Search className="h-4 w-4" />
            {searching ? 'Searching...' : 'Test Retrieval'}
          </button>
        </form>

        {results.length > 0 && (
          <div className="mt-4 space-y-3">
            {results.map((r) => (
              <div key={r.chunk_id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono text-xs text-cyan-300">
                    {r.document_name} :: {r.section_heading}
                    <span className="ml-2 text-slate-500">({r.source_location})</span>
                  </div>
                  <div className="font-mono text-xs text-slate-400">
                    Score {r.score} (sem {r.semantic_score} / kw {r.keyword_score})
                  </div>
                </div>
                <pre className="mt-2 whitespace-pre-wrap font-mono text-xs text-slate-300">{r.content}</pre>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
