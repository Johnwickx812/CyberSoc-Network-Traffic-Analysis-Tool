const API_BASE = '/api/v1'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, options)
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || `Request failed: ${res.status}`)
  }
  return res.json()
}

export interface UploadResponse {
  analysis_id: string
  filename: string
  file_size: number
  status: string
  message: string
}

export interface StatusResponse {
  analysis_id: string
  status: string
  error: string | null
  created_at: string | null
  completed_at: string | null
}

export interface DashboardResponse {
  analysis_id: string
  filename: string
  status: string
  dashboard: Record<string, unknown>
  risk_score: number
  risk_classification: string
  executive_summary: string
  network: Record<string, unknown>
  dns: Record<string, unknown>
  http: Record<string, unknown>
  tls: Record<string, unknown>
  malware: Record<string, unknown>
  threat_intel: Record<string, unknown>
}

export const api = {
  upload: (file: File): Promise<UploadResponse> => {
    const form = new FormData()
    form.append('file', file)
    return request('/upload', { method: 'POST', body: form })
  },

  getStatus: (id: string): Promise<StatusResponse> =>
    request(`/status/${id}`),

  getDashboard: (id: string): Promise<DashboardResponse> =>
    request(`/dashboard/${id}`),

  getIOCs: (id: string) => request(`/ioc/${id}`),

  getTimeline: (id: string) => request(`/timeline/${id}`),

  getSummary: (id: string) => request(`/summary/${id}`),

  getReport: (id: string) => request(`/report/${id}`),

  pdfUrl: (id: string) => `${API_BASE}/report/${id}/pdf`,
  csvUrl: (id: string) => `${API_BASE}/report/${id}/csv`,
}

export async function pollUntilComplete(
  id: string,
  onProgress?: (status: string) => void,
  intervalMs = 2000,
  maxAttempts = 300,
): Promise<StatusResponse> {
  for (let i = 0; i < maxAttempts; i++) {
    const status = await api.getStatus(id)
    onProgress?.(status.status)
    if (status.status === 'completed') return status
    if (status.status === 'failed') throw new Error(status.error || 'Analysis failed')
    await new Promise((r) => setTimeout(r, intervalMs))
  }
  throw new Error('Analysis timed out')
}
