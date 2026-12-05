import type {
  HealthResponse,
  DemoScenario,
  DemoScenarioSummary,
  IncidentDetail,
  IncidentListResponse,
  LogUploadResponse,
  RetrievedChunk,
  RunbookMeta,
} from '../types/incident'

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (typeof data?.detail === 'string') {
        message = data.detail
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(message)
  }
  return res.json() as Promise<T>
}

export const api = {
  listDemoScenarios(): Promise<DemoScenarioSummary[]> {
    return fetch('/api/demo/scenarios').then((r) => handleResponse<DemoScenarioSummary[]>(r))
  },

  getDemoScenario(scenarioId: string): Promise<DemoScenario> {
    return fetch(`/api/demo/scenarios/${encodeURIComponent(scenarioId)}`).then((r) =>
      handleResponse<DemoScenario>(r),
    )
  },

  getHealth(): Promise<HealthResponse> {
    return fetch('/api/health').then((r) => handleResponse<HealthResponse>(r))
  },

  listIncidents(): Promise<IncidentListResponse> {
    return fetch('/api/incidents').then((r) => handleResponse<IncidentListResponse>(r))
  },

  getIncident(incidentId: string): Promise<IncidentDetail> {
    return fetch(`/api/incidents/${encodeURIComponent(incidentId)}`).then((r) =>
      handleResponse<IncidentDetail>(r),
    )
  },

  uploadLogs(files: File[]): Promise<LogUploadResponse> {
    const form = new FormData()
    files.forEach((f) => form.append('files', f))
    return fetch('/api/incidents/upload', { method: 'POST', body: form }).then((r) =>
      handleResponse<LogUploadResponse>(r),
    )
  },

  analyzeIncident(payload: {
    batch_id?: string
    inline_logs?: string
    incident_title?: string
    use_runbooks?: boolean
    top_k_runbooks?: number
  }): Promise<IncidentDetail> {
    return fetch('/api/incidents/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }).then((r) => handleResponse<IncidentDetail>(r))
  },

  listRunbooks(): Promise<RunbookMeta[]> {
    return fetch('/api/runbooks').then((r) => handleResponse<RunbookMeta[]>(r))
  },

  uploadRunbooks(files: File[]): Promise<{ runbooks: RunbookMeta[] }> {
    const form = new FormData()
    files.forEach((f) => form.append('files', f))
    return fetch('/api/runbooks/upload', { method: 'POST', body: form }).then((r) =>
      handleResponse<{ runbooks: RunbookMeta[] }>(r),
    )
  },

  deleteRunbook(documentId: string): Promise<{ deleted: boolean; document_id: string }> {
    return fetch(`/api/runbooks/${encodeURIComponent(documentId)}`, {
      method: 'DELETE',
    }).then((r) => handleResponse<{ deleted: boolean; document_id: string }>(r))
  },

  searchRunbooks(query: string, top_k = 5): Promise<{ query: string; results: RetrievedChunk[] }> {
    return fetch('/api/runbooks/search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, top_k }),
    }).then((r) => handleResponse<{ query: string; results: RetrievedChunk[] }>(r))
  },
}
