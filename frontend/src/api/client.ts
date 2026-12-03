const rawApiBase = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '')
const API_BASE = rawApiBase
  ? rawApiBase.endsWith('/api/v1')
    ? rawApiBase
    : `${rawApiBase}/api/v1`
  : '/api/v1'

export function getAuthToken(): string | null {
  return localStorage.getItem('soc_token')
}

export function setAuthToken(token: string | null) {
  if (token) {
    localStorage.setItem('soc_token', token)
  } else {
    localStorage.removeItem('soc_token')
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const token = getAuthToken()
  const headers: Record<string, string> = {
    ...(options?.headers as Record<string, string>),
  }

  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  if (!(options?.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  })

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || `Request failed: ${res.status}`)
  }
  return res.json()
}

export interface User {
  id: string
  username: string
  email: string
  role: string
  created_at: string
}

export interface AuthResponse {
  access_token: string
  token_type: string
  user: User
}

export interface UploadResponse {
  analysis_id: string
  investigation_id: string
  title: string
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

export interface InvestigationListItem {
  id: string
  title: string
  description?: string
  original_filename: string
  owner_username: string
  file_size: number
  status: string
  risk_score: number
  risk_classification: string
  created_at: string
  completed_at?: string
  packet_count: number
  duration_seconds: number
}

export interface InvestigationListResponse {
  items: InvestigationListItem[]
  total: number
  page: number
  limit: number
  pages: number
}

export interface AnalystNote {
  id: string
  author_name: string
  content: string
  created_at: string
}

export interface HostItem {
  ip: string
  role: 'Victim' | 'Internal' | 'Scanner' | 'Miner' | 'C2/Beacon' | 'Data Exfil' | 'External' | string
  is_internal: boolean
  packets_sent: number
  packets_rcvd: number
  total_packets: number
  bytes_sent: number
  bytes_rcvd: number
  total_bytes: number
  protocols: string[]
  outbound_dsts_count: number
  inbound_srcs_count: number
  first_seen?: number
  last_seen?: number
  risk_score: number
  risk_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string
}

export interface ConnectionFlow {
  source_ip: string
  source_port: number
  destination_ip: string
  destination_port: number
  protocol: string
  packets: number
  bytes: number
  duration_seconds: number
  status: string
  suspicion_flags: string[]
  risk_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string
  start_time?: number
  end_time?: number
}

export interface FindingDetail {
  title: string
  finding?: string
  category: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | string
  confidence: 'High Confidence' | 'Medium Confidence' | 'Low Confidence' | string
  evidence: string[]
  flows_involved: string[]
  ioc_references: string[]
  analyst_explanation: string
  plain_summary?: string
  technical_details?: string
  recommended_action?: string
  alternative_explanations?: string[]
  source_ip?: string
  destination_ip?: string
  destination_port?: number
  mitre_technique_id?: string
  mitre_techniques?: string[]
  correlated_indicators?: string[]
}

export interface IOCItem {
  type: string
  value: string
  occurrences: number
  first_seen?: string
  last_seen?: string
  context?: string
  reputation?: string
  virustotal_vendor_ratio?: string
  abuseipdb_score?: number
}

export interface InvestigationDetail {
  id: string
  analysis_id: string
  title: string
  description?: string
  original_filename: string
  owner_username: string
  status: string
  risk_score: number
  risk_classification: string
  executive_summary?: string
  risk_breakdown?: {
    score?: number
    classification?: string
    factors?: Array<{
      category: string
      name: string
      points: number
      description: string
      evidence?: string
    }>
  }
  network?: {
    total_packets?: number
    total_bytes?: number
    duration_seconds?: number
    start_time?: number
    end_time?: number
    protocols?: Record<string, number>
    unique_hosts_count?: number
    internal_hosts_count?: number
    external_hosts_count?: number
    unique_conversations?: number
    top_talkers?: Array<{ host: string; bytes: number }>
    top_destinations?: Array<{ ip: string; bytes: number }>
    top_sources?: Array<{ ip: string; bytes: number }>
    top_protocols?: Array<{ protocol: string; count: number }>
    hosts?: HostItem[]
    connections?: ConnectionFlow[]
  }
  dns?: {
    total_queries?: number
    unique_domains_count?: number
    top_queried_domains?: Array<{ domain: string; count: number }>
    long_domains?: string[]
    nxdomain_requests?: Array<{ client: string; domain: string; type?: string }>
    all_queries?: Array<{ client: string; domain: string; query_type?: string; response_code?: number; count?: number; flagged?: boolean }>
  }
  http?: {
    total_requests?: number
    unique_hosts_count?: number
    requests_list?: Array<{ timestamp?: string; src: string; dst: string; method: string; path: string; status: number; user_agent?: string; flagged?: boolean; reason?: string }>
    suspicious_urls?: Array<{ url: string; reason: string }>
    post_requests?: any[]
    payload_downloads?: any[]
  }
  tls?: {
    total_sni?: number
    sni_list?: Array<{ client: string; server: string; sni: string; version?: string }>
    certificates?: any[]
  }
  ftp?: {
    total_events?: number
    commands?: any[]
    credentials?: any[]
  }
  smtp?: Record<string, unknown>
  iocs?: {
    total_count?: number
    items?: IOCItem[]
  }
  timeline?: Array<{
    timestamp: string | number
    type?: string
    event_type?: string
    summary: string
    src_ip?: string
    dst_ip?: string
    is_suspicious?: boolean
    details?: any
  }>
  malware?: {
    total_findings?: number
    findings?: FindingDetail[]
    assessment?: string
  }
  files?: Record<string, unknown>
  threat_intel?: Record<string, {
    provider?: string
    virustotal?: { vendor_ratio?: string; last_analysis_date?: string; community_score?: number; tags?: string[]; link?: string }
    abuseipdb?: { abuse_score?: number; total_reports?: number; last_reported?: string; link?: string }
    alienvault?: { reputation?: string; pulses_count?: number; link?: string }
    analyst_summary?: string
  }>
  mitre_mapping?: Array<{
    technique_id: string
    technique_name: string
    tactic: string
    severity: string
    confidence: string
    description: string
    evidence: string
    finding_title: string
    mitre_url: string
  }>
  dashboard?: Record<string, unknown>
  notes?: AnalystNote[]
  tags?: string[]
  created_at?: string
  completed_at?: string
}

export interface DashboardOverview {
  total_investigations: number
  investigations_today: number
  active_analyses: number
  completed_analyses: number
  critical_findings_count: number
  high_risk_investigations: number
  recent_investigations: Array<{
    id: string
    title: string
    filename: string
    risk_score: number
    risk_classification: string
    status: string
    created_at: string
  }>
  recent_alerts: Array<{
    id: string
    title: string
    severity: string
    confidence: string
    source_ip?: string
    destination_ip?: string
    investigation_id: string
  }>
}

export const api = {
  // Auth
  login: (username: string, password: string): Promise<AuthResponse> =>
    request('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),

  register: (username: string, email: string, password: string, role = 'analyst'): Promise<User> =>
    request('/auth/register', { method: 'POST', body: JSON.stringify({ username, email, password, role }) }),

  me: (): Promise<User> => request('/auth/me'),

  // Upload & Analyze
  upload: (file: File, title?: string, description?: string): Promise<UploadResponse> => {
    const form = new FormData()
    form.append('file', file)
    if (title) form.append('title', title)
    if (description) form.append('description', description)
    return request('/upload', { method: 'POST', body: form })
  },

  getStatus: (id: string): Promise<StatusResponse> => request(`/status/${id}`),

  // Investigations
  getInvestigations: (params?: {
    search?: string
    risk?: string
    status?: string
    page?: number
    limit?: number
  }): Promise<InvestigationListResponse> => {
    const query = new URLSearchParams()
    if (params?.search) query.set('search', params.search)
    if (params?.risk) query.set('risk', params.risk)
    if (params?.status) query.set('status', params.status)
    if (params?.page) query.set('page', params.page.toString())
    if (params?.limit) query.set('limit', params.limit.toString())
    return request(`/investigations?${query.toString()}`)
  },

  getInvestigation: (id: string): Promise<InvestigationDetail> => request(`/investigations/${id}`),

  getDashboard: (id: string): Promise<InvestigationDetail> => request(`/investigations/${id}`),

  getIOCs: (id: string) => request(`/ioc/${id}`),

  getTimeline: (id: string) => request(`/timeline/${id}`),

  updateInvestigation: (id: string, data: { title?: string; description?: string; tags?: string[] }) =>
    request(`/investigations/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),

  deleteInvestigation: (id: string) => request(`/investigations/${id}`, { method: 'DELETE' }),

  // Notes
  addNote: (id: string, content: string) =>
    request(`/investigations/${id}/notes`, { method: 'POST', body: JSON.stringify({ content }) }),

  deleteNote: (id: string, noteId: string) =>
    request(`/investigations/${id}/notes/${noteId}`, { method: 'DELETE' }),

  // Dashboard Overview
  getDashboardOverview: (): Promise<DashboardOverview> => request('/dashboard/overview'),

  // Audit Logs
  getAuditLogs: (page = 1, limit = 30): Promise<{ items: any[]; total: number; page: number; limit: number }> =>
    request(`/audit-logs?page=${page}&limit=${limit}`),

  // Reports URLs
  pdfUrl: (id: string) => `${API_BASE}/report/${id}/pdf`,
  csvUrl: (id: string, dataset = 'zip') => `${API_BASE}/report/${id}/csv?dataset=${dataset}`,
  jsonUrl: (id: string) => `${API_BASE}/report/${id}/json`,
}

export async function downloadReportFile(urlPath: string, defaultFilename: string) {
  const token = getAuthToken()
  const headers: Record<string, string> = {}
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  const resolvedUrl =
    urlPath.startsWith('http://') || urlPath.startsWith('https://') || urlPath.startsWith('/api')
      ? urlPath
      : `${API_BASE}${urlPath}`
  const res = await fetch(resolvedUrl, { headers })
  if (!res.ok) {
    throw new Error(`Download failed: ${res.statusText}`)
  }

  const blob = await res.blob()
  const blobUrl = window.URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = blobUrl

  const disposition = res.headers.get('Content-Disposition')
  let filename = defaultFilename
  if (disposition && disposition.includes('filename=')) {
    const matches = /filename[^;=\n]*=((['"]).*?\2|[^;\n]*)/.exec(disposition)
    if (matches != null && matches[1]) {
      filename = matches[1].replace(/['"]/g, '')
    }
  }
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.URL.revokeObjectURL(blobUrl)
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
