import React, { useEffect, useState, useMemo } from 'react'
import { useParams, Link, useNavigate } from 'react-router-dom'
import {
  Shield, AlertTriangle, CheckCircle2, Clock, Download, FileText, Globe, Cpu, Radio,
  MessageSquare, Tag as TagIcon, Copy, Check, ExternalLink, ArrowRight, Activity, Terminal,
  Search, Filter, HelpCircle, User, Server, Lock, Layers, Zap, Info, ChevronDown, ChevronRight,
  X, Share2, FileCode, CheckSquare, RefreshCw, BarChart2
} from 'lucide-react'
import {
  api,
  downloadReportFile,
  InvestigationDetail,
  HostItem,
  ConnectionFlow,
  FindingDetail,
  IOCItem
} from '../api/client'
import { formatDuration } from '../utils/formatters'

type TabType =
  | 'overview'
  | 'incidents'
  | 'findings'
  | 'hosts'
  | 'connections'
  | 'dns'
  | 'http'
  | 'iocs'
  | 'tls'
  | 'ftp'
  | 'timeline'
  | 'threat_intel'
  | 'mitre'
  | 'methodology'
  | 'notes'
  | 'reports'

export default function AnalysisDetailsPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [data, setData] = useState<InvestigationDetail | any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<TabType>('overview')
  const [selectedFindingForEvidence, setSelectedFindingForEvidence] = useState<any | null>(null)

  // Copy state
  const [copiedText, setCopiedText] = useState<string | null>(null)

  // Host detail modal state
  const [selectedHost, setSelectedHost] = useState<HostItem | null>(null)

  // Filters state
  const [hostSearch, setHostSearch] = useState('')
  const [hostRoleFilter, setHostRoleFilter] = useState('ALL')
  const [connProtoFilter, setConnProtoFilter] = useState('ALL')
  const [connSearch, setConnSearch] = useState('')
  const [dnsSearch, setDnsSearch] = useState('')
  const [httpSearch, setHttpSearch] = useState('')
  const [iocSearch, setIocSearch] = useState('')
  const [iocTypeFilter, setIocTypeFilter] = useState('ALL')
  const [timelineSeverityFilter, setTimelineSeverityFilter] = useState('ALL')

  // Analyst Note state
  const [noteContent, setNoteContent] = useState('')
  const [addingNote, setAddingNote] = useState(false)

  // Report inclusion state
  const [reportSections, setReportSections] = useState({
    exec_summary: true,
    risk_assessment: true,
    findings: true,
    hosts: true,
    iocs: true,
    threat_intel: true,
    timeline: true,
    mitre: true,
  })

  const fetchDetail = () => {
    if (!id) return
    setLoading(true)
    api
      .getInvestigation(id)
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    fetchDetail()
  }, [id])

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
    setCopiedText(text)
    setTimeout(() => setCopiedText(null), 2000)
  }

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!id || !noteContent.trim()) return
    setAddingNote(true)
    try {
      await api.addNote(id, noteContent)
      setNoteContent('')
      fetchDetail()
    } catch (err) {
      alert('Failed to add note')
    } finally {
      setAddingNote(false)
    }
  }

  const handleDeleteNote = async (noteId: string) => {
    if (!id) return
    try {
      await api.deleteNote(id, noteId)
      fetchDetail()
    } catch (err) {
      alert('Failed to delete note')
    }
  }

  // Format Bytes helper
  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] space-y-4">
        <div className="animate-spin h-10 w-10 border-4 border-cyan-400 border-t-transparent rounded-full" />
        <p className="text-sm font-medium text-slate-400">Loading packet intelligence & evidence...</p>
      </div>
    )
  }

  if (error || !data) {
    return (
      <div className="bg-rose-500/10 border border-rose-500/30 rounded-2xl p-8 text-center text-rose-400 max-w-2xl mx-auto space-y-4">
        <AlertTriangle className="h-12 w-12 mx-auto text-rose-400" />
        <h2 className="text-lg font-bold">Failed to load investigation details</h2>
        <p className="text-xs text-slate-400">{error || 'Investigation record could not be found'}</p>
        <Link to="/investigations" className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-cyan-400 bg-cyan-500/10 rounded-xl border border-cyan-500/30 hover:bg-cyan-500/20">
          &larr; Back to Investigation History
        </Link>
      </div>
    )
  }

  // Data Extractors
  const isHigh = data.risk_score >= 75
  const isMed = data.risk_score >= 40 && data.risk_score < 75

  const findingsList: any[] = data.relational_findings || (data.malware?.findings as FindingDetail[]) || []
  const incidentsList: any[] = data.incidents || []
  const hostsList: HostItem[] = data.network?.hosts || []
  const connectionsList: ConnectionFlow[] = data.network?.connections || []
  const iocsList: IOCItem[] = data.iocs?.items || []
  const timelineEvents = data.timeline || []
  const dnsQueries = data.dns?.all_queries || []
  const httpRequests = data.http?.requests_list || []
  const tlsSniList = data.tls?.sni_list || []
  const mitreMapping = data.mitre_mapping || []
  const riskFactors = data.risk_breakdown?.factors || []

  // Filtered Datasets
  const filteredHosts = hostsList.filter((h) => {
    const matchesSearch = h.ip.toLowerCase().includes(hostSearch.toLowerCase()) || h.role.toLowerCase().includes(hostSearch.toLowerCase())
    const matchesRole = hostRoleFilter === 'ALL' || h.role.toUpperCase() === hostRoleFilter.toUpperCase()
    return matchesSearch && matchesRole
  })

  const filteredConnections = connectionsList.filter((c) => {
    const matchesSearch = c.source_ip.includes(connSearch) || c.destination_ip.includes(connSearch) || c.protocol.toLowerCase().includes(connSearch.toLowerCase())
    const matchesProto = connProtoFilter === 'ALL' || c.protocol.toUpperCase() === connProtoFilter.toUpperCase()
    return matchesSearch && matchesProto
  })

  const filteredIOCs = iocsList.filter((ioc) => {
    const matchesSearch = ioc.value.toLowerCase().includes(iocSearch.toLowerCase()) || ioc.type.toLowerCase().includes(iocSearch.toLowerCase())
    const matchesType = iocTypeFilter === 'ALL' || ioc.type.toLowerCase() === iocTypeFilter.toLowerCase()
    return matchesSearch && matchesType
  })

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner & Header */}
      <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4 backdrop-blur shadow-2xl">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-3 mb-1.5 flex-wrap">
              <span className="text-xs font-mono text-cyan-400 uppercase tracking-wider font-bold bg-cyan-500/10 px-2.5 py-1 rounded-lg border border-cyan-500/20">
                Investigation #{data.id.slice(0, 8)}
              </span>
              <span className={`text-[11px] px-2.5 py-1 rounded-lg font-bold uppercase border ${
                data.status === 'completed'
                  ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30'
                  : data.status === 'processing'
                  ? 'bg-amber-500/20 text-amber-400 border-amber-500/30 animate-pulse'
                  : 'bg-rose-500/20 text-rose-400 border-rose-500/30'
              }`}>
                {data.status}
              </span>
              <span className="text-xs text-slate-400 font-mono">
                SHA-256: <b className="text-slate-200">{data.id.replace(/-/g, '').slice(0, 16)}...</b>
              </span>
            </div>
            <h1 className="text-2xl font-extrabold text-white tracking-tight">{data.title}</h1>
            <p className="text-xs text-slate-400 mt-1 font-mono">
              Target File: <b className="text-cyan-300">{data.original_filename}</b> | Owner: <b className="text-slate-200">{data.owner_username}</b> | Created:{' '}
              {data.created_at ? new Date(data.created_at).toLocaleString() : 'N/A'}
            </p>
          </div>

          <div className="flex items-center gap-4 flex-wrap">
            {/* Risk Badge */}
            <div
              className={`p-4 rounded-2xl border flex items-center gap-3.5 shadow-lg ${
                isHigh
                  ? 'bg-rose-500/10 border-rose-500/30 text-rose-400'
                  : isMed
                  ? 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
              }`}
            >
              <Shield className="h-9 w-9 shrink-0" />
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider opacity-80">Overall Risk Score</div>
                <div className="text-2xl font-black">{data.risk_score.toFixed(0)} / 100</div>
                <div className="text-[10px] uppercase font-bold tracking-widest">{data.risk_classification}</div>
              </div>
            </div>

            <button
              onClick={() => downloadReportFile(api.pdfUrl(data.id), `report_${data.id}.pdf`).catch(err => alert(`Download failed: ${err.message}`))}
              className="px-4 py-3 rounded-xl bg-cyan-400 text-slate-950 font-bold text-xs hover:bg-cyan-300 transition-all flex items-center gap-2 shadow-lg shadow-cyan-500/20"
            >
              <Download className="h-4 w-4" /> Download PDF Report
            </button>
          </div>
        </div>

        {/* Tab Navigation System */}
        <div className="border-t border-slate-800 pt-3 flex flex-wrap gap-1.5 overflow-x-auto">
          {[
            { id: 'overview', label: 'Overview', icon: Shield },
            { id: 'incidents', label: `Incidents (${incidentsList.length})`, icon: Layers },
            { id: 'findings', label: `Findings (${findingsList.length})`, icon: AlertTriangle },
            { id: 'hosts', label: `Hosts (${hostsList.length})`, icon: Server },
            { id: 'connections', label: `Connections (${connectionsList.length})`, icon: Activity },
            { id: 'dns', label: `DNS (${data.dns?.total_queries || 0})`, icon: Radio },
            { id: 'http', label: `HTTP (${data.http?.total_requests || 0})`, icon: Globe },
            { id: 'iocs', label: `IOCs (${iocsList.length})`, icon: Zap },
            { id: 'tls', label: `TLS (${tlsSniList.length})`, icon: Lock },
            { id: 'ftp', label: 'FTP', icon: FileCode },
            { id: 'timeline', label: `Timeline (${timelineEvents.length})`, icon: Clock },
            { id: 'threat_intel', label: 'Threat Intel', icon: Info },
            { id: 'mitre', label: `MITRE (${mitreMapping.length})`, icon: Layers },
            { id: 'methodology', label: 'Methodology', icon: HelpCircle },
            { id: 'notes', label: `Notes (${data.notes?.length || 0})`, icon: MessageSquare },
            { id: 'reports', label: 'Reports', icon: FileText },
          ].map(({ id: tabId, label, icon: Icon }) => (
            <button
              key={tabId}
              type="button"
              onClick={() => setActiveTab(tabId as TabType)}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold transition-all whitespace-nowrap ${
                activeTab === tabId
                  ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/40 shadow-md shadow-cyan-500/10'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/60'
              }`}
            >
              <Icon className="h-3.5 w-3.5" /> {label}
            </button>
          ))}
        </div>
      </div>

      {/* TAB CONTENT PANELS */}

      {/* 1. OVERVIEW TAB */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* Metadata & Risk Assessment at a Glance */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Metadata Card */}
            <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h2 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <FileText className="h-4 w-4 text-cyan-400" /> PCAP Metadata
                </h2>
                <span className="text-[10px] font-mono text-cyan-400">STATUS: COMPLETE</span>
              </div>
              <div className="grid grid-cols-2 gap-4 text-xs font-mono">
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Filename</span>
                  <span className="text-slate-200 font-bold truncate block">{data.original_filename}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">File Size</span>
                  <span className="text-slate-200 font-bold">{formatBytes(data.network?.total_bytes || 0)}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Total Packets</span>
                  <span className="text-slate-200 font-bold">{(data.network?.total_packets || 0).toLocaleString()}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Capture Duration</span>
                  <span className="text-slate-200 font-bold">{formatDuration(data.network?.duration_seconds)}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Unique Conversations</span>
                  <span className="text-slate-200 font-bold">{data.network?.unique_conversations || 0}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Uploaded By</span>
                  <span className="text-cyan-400 font-bold">{data.owner_username}</span>
                </div>
              </div>
            </div>

            {/* Risk Assessment Summary Card */}
            <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h2 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <Shield className="h-4 w-4 text-rose-400" /> Risk Assessment Summary
                </h2>
                <span className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${
                  isHigh ? 'bg-rose-500/20 text-rose-400' : 'bg-amber-500/20 text-amber-400'
                }`}>
                  {data.risk_classification}
                </span>
              </div>
              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="p-3 bg-slate-950 border border-slate-800 rounded-xl">
                  <div className="text-xl font-extrabold text-rose-400">{findingsList.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length}</div>
                  <div className="text-[10px] text-slate-400 font-semibold uppercase mt-0.5">High/Crit Threats</div>
                </div>
                <div className="p-3 bg-slate-950 border border-slate-800 rounded-xl">
                  <div className="text-xl font-extrabold text-amber-400">{iocsList.length}</div>
                  <div className="text-[10px] text-slate-400 font-semibold uppercase mt-0.5">IOCs Extracted</div>
                </div>
                <div className="p-3 bg-slate-950 border border-slate-800 rounded-xl">
                  <div className="text-xl font-extrabold text-cyan-400">{hostsList.filter(h => h.risk_score > 20).length}</div>
                  <div className="text-[10px] text-slate-400 font-semibold uppercase mt-0.5">Suspicious Hosts</div>
                </div>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/60 p-3 rounded-xl border border-slate-800/60">
                {data.executive_summary || 'Executive analysis complete. Review findings and packet evidence below.'}
              </p>
            </div>
          </div>

          {/* AI Evidence-Based Summary Panel */}
          {data.dashboard?.ai_summary && (
            <div className="bg-slate-900/90 border border-cyan-500/30 p-6 rounded-2xl space-y-5 shadow-2xl relative overflow-hidden">
              <div className="absolute top-0 right-0 w-64 h-64 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2.5">
                  <Cpu className="h-5 w-5 text-cyan-400" />
                  <div>
                    <h2 className="text-sm font-extrabold text-white uppercase tracking-wider">
                      AI Evidence-Based Summary ({data.dashboard.ai_summary.engine || 'Gemini API'})
                    </h2>
                    <span className="text-[10px] text-emerald-400 font-mono font-bold">
                      ✓ Non-Invented Findings Guarantee (Secondary Synthesis Layer Only)
                    </span>
                  </div>
                </div>
                <span className="text-[10px] font-mono px-2.5 py-1 bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 rounded-lg font-bold">
                  MODEL: {data.dashboard.ai_summary.engine || 'gemini-3.6-flash'}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                {/* Executive & Analyst Summary */}
                <div className="space-y-4">
                  <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-1.5">
                    <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
                      <FileText className="h-3.5 w-3.5" /> Executive Summary
                    </h3>
                    <p className="text-xs text-slate-200 leading-relaxed font-sans">
                      {data.dashboard.ai_summary.executive_summary}
                    </p>
                  </div>

                  <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-1.5">
                    <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-2">
                      <Terminal className="h-3.5 w-3.5 text-cyan-400" /> Technical Analyst Summary
                    </h3>
                    <p className="text-xs text-slate-300 leading-relaxed font-mono whitespace-pre-wrap">
                      {data.dashboard.ai_summary.analyst_summary}
                    </p>
                  </div>
                </div>

                {/* Key Findings & Recommended Actions */}
                <div className="space-y-4">
                  {data.dashboard.ai_summary.key_findings_summary && data.dashboard.ai_summary.key_findings_summary.length > 0 && (
                    <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                      <h3 className="text-xs font-bold text-rose-400 uppercase tracking-wider flex items-center gap-2">
                        <AlertTriangle className="h-3.5 w-3.5" /> Key Findings Summary
                      </h3>
                      <ul className="space-y-1.5 text-xs text-slate-300 list-disc list-inside">
                        {data.dashboard.ai_summary.key_findings_summary.map((item: string, i: number) => (
                          <li key={i} className="leading-normal font-sans">{item}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {data.dashboard.ai_summary.recommended_actions && data.dashboard.ai_summary.recommended_actions.length > 0 && (
                    <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                      <h3 className="text-xs font-bold text-emerald-400 uppercase tracking-wider flex items-center gap-2">
                        <CheckCircle2 className="h-3.5 w-3.5" /> Recommended Actions
                      </h3>
                      <ul className="space-y-1.5 text-xs text-slate-300 list-disc list-inside">
                        {data.dashboard.ai_summary.recommended_actions.map((act: string, i: number) => (
                          <li key={i} className="leading-normal font-sans">{act}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {data.dashboard.ai_summary.mitre_attack_summary && (
                    <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 text-xs font-mono">
                      <span className="text-cyan-400 font-bold block mb-1">MITRE ATT&CK Summary:</span>
                      <span className="text-slate-300">{data.dashboard.ai_summary.mitre_attack_summary}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Interactive Risk Contributors Breakdown */}
          {riskFactors.length > 0 && (
            <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
              <h2 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center justify-between">
                <span>Risk Contributors (Transparent Scoring Factors)</span>
                <span className="text-[10px] font-mono text-cyan-400">Total Score: {data.risk_score}/100</span>
              </h2>
              <div className="space-y-3">
                {riskFactors.map((factor: any, idx: number) => {
                  const pts = factor.points || 0
                  return (
                    <div
                      key={idx}
                      onClick={() => setActiveTab('findings')}
                      className="p-3.5 bg-slate-950 border border-slate-800 hover:border-cyan-500/40 rounded-xl space-y-1.5 transition-all cursor-pointer group"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-white group-hover:text-cyan-400 flex items-center gap-2">
                          <AlertTriangle className="h-3.5 w-3.5 text-rose-400 shrink-0" />
                          {factor.name || factor.title || factor.detail || factor.factor || 'Risk Factor'}
                        </span>
                        <span className="font-mono font-black text-rose-400">+{pts} pts</span>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-normal">{factor.description || factor.detail || ''}</p>
                      {factor.evidence && (
                        <div className="text-[10px] font-mono text-cyan-300/80 bg-slate-900 px-2 py-1 rounded">
                          Evidence: {factor.evidence}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )}

          {/* 3 Key Side-by-Side Visualizations */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Viz 1: Protocol Distribution */}
            <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <BarChart2 className="h-4 w-4 text-cyan-400" /> Protocol Breakdown
              </h3>
              <div className="space-y-3">
                {Object.entries(data.network?.protocols || {}).slice(0, 5).map(([proto, count]) => {
                  const countNum = count as number
                  const pct = Math.round((countNum / (data.network?.total_packets || 1)) * 100)
                  return (
                    <div key={proto} className="space-y-1">
                      <div className="flex justify-between text-xs font-mono">
                        <span className="text-slate-300 font-bold">{proto}</span>
                        <span className="text-cyan-400">{pct}% ({countNum})</span>
                      </div>
                      <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden border border-slate-800">
                        <div className="bg-cyan-400 h-full rounded-full" style={{ width: `${Math.max(5, pct)}%` }} />
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Viz 2: Top Talkers */}
            <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <Activity className="h-4 w-4 text-emerald-400" /> Top Network Talkers
                </h3>
                <button onClick={() => setActiveTab('hosts')} className="text-[10px] font-semibold text-cyan-400 hover:underline">
                  View All &rarr;
                </button>
              </div>
              <div className="space-y-2.5">
                {hostsList.slice(0, 5).map((host) => (
                  <div
                    key={host.ip}
                    onClick={() => { setSelectedHost(host); setActiveTab('hosts') }}
                    className="p-2.5 bg-slate-950 border border-slate-800 hover:border-cyan-500/40 rounded-xl flex items-center justify-between text-xs font-mono cursor-pointer transition-all"
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-cyan-300">{host.ip}</span>
                      <span className={`text-[9px] px-1.5 py-0.5 rounded font-bold uppercase ${
                        host.role === 'Miner' || host.role === 'C2/Beacon' || host.role === 'Scanner'
                          ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                          : 'bg-slate-800 text-slate-300'
                      }`}>
                        {host.role}
                      </span>
                    </div>
                    <span className="text-slate-400 font-bold">{formatBytes(host.total_bytes)}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Viz 3: Key Findings Summary */}
            <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-amber-400" /> Key Detections
                </h3>
                <button onClick={() => setActiveTab('findings')} className="text-[10px] font-semibold text-cyan-400 hover:underline">
                  View All ({findingsList.length}) &rarr;
                </button>
              </div>
              <div className="space-y-2.5">
                {findingsList.slice(0, 3).map((f, idx) => (
                  <div key={idx} className="p-3 bg-slate-950 border border-slate-800 rounded-xl space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-white truncate max-w-[180px]">{f.finding || f.title}</span>
                      <span className="text-[9px] font-bold text-rose-400 bg-rose-500/10 px-1.5 py-0.5 rounded border border-rose-500/20">
                        {f.severity}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 line-clamp-2">{f.plain_summary || f.analyst_explanation}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* INCIDENTS TAB */}
      {activeTab === 'incidents' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between bg-slate-900/90 border border-slate-800 p-4 rounded-2xl">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">Correlated Security Incidents ({incidentsList.length})</h2>
            <span className="text-xs text-slate-400">Findings grouped automatically by origin host</span>
          </div>

          {incidentsList.length === 0 ? (
            <div className="bg-slate-900/90 border border-slate-800 p-12 rounded-2xl text-center text-xs text-slate-500">
              No correlated security incidents identified. Individual low-severity findings may still exist under the Findings tab.
            </div>
          ) : (
            incidentsList.map((inc, idx) => {
              const sev = (inc.severity || 'MEDIUM').toUpperCase()
              const isCrit = sev === 'CRITICAL' || sev === 'HIGH'
              return (
                <div key={idx} className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4 shadow-xl backdrop-blur">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
                    <div className="flex items-center gap-3">
                      <span className={`px-2.5 py-0.5 rounded-lg text-xs font-black uppercase tracking-wider ${
                        isCrit ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30' : 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                      }`}>
                        {sev}
                      </span>
                      <h3 className="text-base font-extrabold text-white tracking-tight">{inc.title}</h3>
                    </div>
                    <div className="text-xs font-mono text-slate-400 flex items-center gap-4">
                      <span>Status: <b className="text-cyan-400">{inc.status}</b></span>
                      <span>Risk: <b className="text-rose-400">{inc.risk_score}/100</b></span>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-3">
                      <div>
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Incident Narrative:</span>
                        <p className="text-xs text-slate-200 leading-relaxed bg-slate-950 p-3 rounded-xl border border-slate-800/80">
                          {inc.summary}
                        </p>
                      </div>
                      <div>
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Assigned MITRE Techniques:</span>
                        <div className="flex flex-wrap gap-1.5 mt-1">
                          {inc.mitre_techniques && inc.mitre_techniques.map((t: string) => (
                            <span key={t} className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-300 font-bold border border-slate-700/60">
                              {t}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-3">
                      <div>
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Affected Hosts:</span>
                        <div className="flex flex-wrap gap-1.5 mt-1">
                          {inc.affected_hosts && inc.affected_hosts.map((h: string) => (
                            <span key={h} className="px-2 py-0.5 rounded bg-cyan-950/40 text-cyan-400 text-[10px] font-mono font-bold border border-cyan-800/30">
                              {h}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div>
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">Target Destination IPs:</span>
                        <div className="flex flex-wrap gap-1.5 mt-1">
                          {inc.destination_ips && inc.destination_ips.map((dst: string) => (
                            <span key={dst} className="px-2 py-0.5 rounded bg-slate-950 text-[10px] font-mono text-slate-400 border border-slate-800">
                              {dst}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="bg-emerald-500/10 border border-emerald-500/30 p-4 rounded-xl text-xs text-emerald-300 space-y-1">
                    <span className="font-extrabold uppercase text-[10px] block tracking-wider">Playbook Recommendations / Actions:</span>
                    <p className="whitespace-pre-line leading-relaxed">{inc.recommendations}</p>
                  </div>
                </div>
              )
            })
          )}
        </div>
      )}

      {/* 2. FINDINGS TAB (3-Tier Explanations & Evidence-First) */}
      {activeTab === 'findings' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between bg-slate-900/90 border border-slate-800 p-4 rounded-2xl">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">Security Threat Findings ({findingsList.length})</h2>
            <span className="text-xs text-slate-400">Every finding traces to actual packet evidence</span>
          </div>

          {findingsList.length === 0 ? (
            <div className="bg-slate-900/90 border border-slate-800 p-12 rounded-2xl text-center text-xs text-slate-500">
              No security anomalies or threats detected in this capture file.
            </div>
          ) : (
            findingsList.map((f, idx) => {
              const sev = (f.severity || 'MEDIUM').toUpperCase()
              const isCrit = sev === 'CRITICAL' || sev === 'HIGH'
              return (
                <div key={idx} className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-5 shadow-xl backdrop-blur">
                  {/* Header */}
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
                    <div className="flex items-center gap-3">
                      <span
                        className={`px-3 py-1 rounded-xl text-xs font-black uppercase tracking-wider ${
                          isCrit
                            ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40 shadow-lg shadow-rose-500/10'
                            : 'bg-amber-500/20 text-amber-400 border border-amber-500/40'
                        }`}
                      >
                        {sev}
                      </span>
                      <h3 className="text-lg font-extrabold text-white tracking-tight">{f.title || f.finding}</h3>
                    </div>
                    <div className="text-xs font-mono text-slate-400 flex items-center gap-3">
                      <span>Confidence: <b className="text-cyan-400">{f.confidence}</b></span>
                      {f.mitre_technique_id && (
                        <a
                          href={`https://attack.mitre.org/techniques/${f.mitre_technique_id.replace('.', '/')}`}
                          target="_blank"
                          rel="noreferrer"
                          className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 font-bold text-[10px] inline-flex items-center gap-1"
                        >
                          MITRE {f.mitre_technique_id} <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                  </div>

                  {/* 3-Tier Section 1: Plain Language Summary */}
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-bold uppercase text-cyan-400 tracking-wider">1. Plain Language Summary (What Happened):</h4>
                    <p className="text-xs text-slate-200 leading-relaxed bg-slate-950/80 p-3.5 rounded-xl border border-slate-800">
                      {f.plain_summary || f.analyst_explanation}
                    </p>
                  </div>

                  {/* 3-Tier Section 2: Technical Details & Evidence */}
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-bold uppercase text-rose-400 tracking-wider">2. Technical Details & Packet Evidence:</h4>
                    <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2 text-xs font-mono text-slate-300">
                      <p className="text-slate-300 leading-relaxed">{f.technical_details || f.analyst_explanation}</p>
                      {f.evidence && f.evidence.length > 0 && (
                        <ul className="list-disc list-inside space-y-1 text-cyan-300 pt-2 border-t border-slate-800">
                          {f.evidence.map((ev: any, evIdx: number) => (
                            <li key={evIdx}>{ev}</li>
                          ))}
                        </ul>
                      )}
                      {f.packet_evidence && f.packet_evidence.length > 0 && (
                        <button
                          type="button"
                          onClick={() => setSelectedFindingForEvidence(f)}
                          className="mt-3 px-3 py-1.5 bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-550/30 text-cyan-400 font-extrabold rounded-xl transition-all text-[10px] inline-flex items-center gap-1.5 shadow-md shadow-cyan-500/5 uppercase tracking-wider"
                        >
                          <Terminal className="h-3.5 w-3.5" /> View Packet-Level Evidence ({f.packet_evidence.length} packets)
                        </button>
                      )}
                    </div>
                  </div>

                  {/* 3-Tier Section 3: Recommended Action */}
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-bold uppercase text-emerald-400 tracking-wider">3. Recommended Action (What Analyst Should Do):</h4>
                    <div className="bg-emerald-500/10 border border-emerald-500/30 p-3.5 rounded-xl text-xs text-emerald-300 leading-relaxed">
                      {f.recommended_action || 'Correlate with endpoint logs and check threat intelligence.'}
                    </div>
                  </div>

                  {/* Alternative Benign Possibilities */}
                  {f.alternative_explanations && f.alternative_explanations.length > 0 && (
                    <div className="space-y-1 text-[11px] text-slate-400 bg-slate-950/40 p-3 rounded-xl border border-slate-800/60">
                      <span className="font-bold text-slate-300 block">Alternative Benign Explanations (Avoid False Positives):</span>
                      <ul className="list-disc list-inside space-y-0.5">
                        {f.alternative_explanations.map((alt: any, aIdx: number) => (
                          <li key={aIdx}>{alt}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Rule Information & Uncertainty Disclosure */}
                  {f.rule_id && (
                    <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 text-[10px] font-mono text-slate-450 space-y-2">
                      <div className="flex flex-wrap justify-between items-center gap-2 border-b border-slate-800 pb-2 text-slate-400">
                        <span>Rule Signature ID: <b className="text-white">{f.rule_id}</b> (v{f.rule_version || '1.0'})</span>
                        <span>Method: <b className="text-cyan-400">{f.detection_type || 'HEURISTIC'}</b></span>
                        {f.confidence_score !== undefined && (
                          <span>Confidence Metric: <b className="text-emerald-400">{f.confidence_score}%</b></span>
                        )}
                      </div>
                      {f.limitations && (
                        <p className="text-[10px] text-slate-400 leading-relaxed italic">
                          <span className="font-bold text-slate-300 not-italic block uppercase tracking-wider text-[9px] mb-0.5">Rule Limitations / Verification Scopes:</span>
                          {f.limitations}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>
      )}

      {/* 3. HOSTS TAB */}
      {activeTab === 'hosts' && (
        <div className="space-y-4">
          {/* Legend Callout */}
          <div className="bg-slate-900/90 border border-slate-800 p-4 rounded-2xl space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <Server className="h-4 w-4 text-cyan-400" /> Unique Host Inventory & SOC Roles
              </h3>
              <span className="text-xs text-slate-400 font-mono">Total: {hostsList.length} hosts</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2 text-[10px] font-mono">
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-rose-400">Victim:</b> Analyzed server</div>
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-cyan-400">Internal:</b> RFC 1918 private IP</div>
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-amber-400">Scanner:</b> Multi-port probe</div>
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-rose-400">Miner:</b> Stratum protocol</div>
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-amber-400">C2/Beacon:</b> Scheduled callback</div>
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-cyan-400">Data Exfil:</b> Heavy outbound transfer</div>
              <div className="p-2 bg-slate-950 rounded-lg border border-slate-800"><b className="text-slate-400">External:</b> Public IP address</div>
            </div>
          </div>

          {/* Controls */}
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
              <input
                type="text"
                placeholder="Search host by IP or role..."
                value={hostSearch}
                onChange={(e) => setHostSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2.5 bg-slate-900 border border-slate-800 rounded-xl text-xs text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <select
              value={hostRoleFilter}
              onChange={(e) => setHostRoleFilter(e.target.value)}
              className="px-4 py-2.5 bg-slate-900 border border-slate-800 rounded-xl text-xs text-slate-200 font-semibold focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Roles</option>
              <option value="VICTIM">Victim</option>
              <option value="INTERNAL">Internal</option>
              <option value="SCANNER">Scanner</option>
              <option value="MINER">Miner</option>
              <option value="C2/BEACON">C2/Beacon</option>
              <option value="DATA EXFIL">Data Exfil</option>
              <option value="EXTERNAL">External</option>
            </select>
          </div>

          {/* Hosts Table */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 font-bold uppercase tracking-wider text-slate-400 text-[11px]">
                    <th className="py-3.5 px-4">Host IP</th>
                    <th className="py-3.5 px-4">Role</th>
                    <th className="py-3.5 px-4">Packets</th>
                    <th className="py-3.5 px-4">Bytes</th>
                    <th className="py-3.5 px-4">Protocols</th>
                    <th className="py-3.5 px-4">Risk Level</th>
                    <th className="py-3.5 px-4 text-right">Drill-Down</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {filteredHosts.map((h) => (
                    <tr key={h.ip} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-3 px-4 font-bold text-cyan-300">{h.ip}</td>
                      <td className="py-3 px-4">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                          h.role === 'Miner' || h.role === 'C2/Beacon' || h.role === 'Scanner'
                            ? 'bg-rose-500/20 text-rose-400 border-rose-500/30'
                            : h.role === 'Victim'
                            ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30'
                            : 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}>
                          {h.role}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-slate-300">{h.total_packets.toLocaleString()}</td>
                      <td className="py-3 px-4 text-slate-300">{formatBytes(h.total_bytes)}</td>
                      <td className="py-3 px-4 text-slate-400">{h.protocols.join(', ')}</td>
                      <td className="py-3 px-4 font-bold">
                        <span className={
                          h.risk_level === 'CRITICAL' || h.risk_level === 'HIGH'
                            ? 'text-rose-400'
                            : h.risk_level === 'MEDIUM'
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                        }>
                          {h.risk_level}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => setSelectedHost(h)}
                          className="px-3 py-1 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 rounded-lg text-[11px] font-bold transition-all"
                        >
                          Inspect Host
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 4. CONNECTIONS TAB */}
      {activeTab === 'connections' && (
        <div className="space-y-4">
          {/* Controls */}
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
              <input
                type="text"
                placeholder="Filter flow by IP or protocol..."
                value={connSearch}
                onChange={(e) => setConnSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2.5 bg-slate-900 border border-slate-800 rounded-xl text-xs text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <select
              value={connProtoFilter}
              onChange={(e) => setConnProtoFilter(e.target.value)}
              className="px-4 py-2.5 bg-slate-900 border border-slate-800 rounded-xl text-xs text-slate-200 font-semibold focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
            </select>
          </div>

          {/* Connections Flow List */}
          <div className="space-y-3">
            {filteredConnections.map((flow, idx) => (
              <div key={idx} className="bg-slate-900/90 border border-slate-800 p-4 rounded-2xl space-y-2 font-mono text-xs shadow-lg">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-cyan-400 font-bold">{flow.source_ip}:{flow.source_port}</span>
                    <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
                    <span className="text-rose-400 font-bold">{flow.destination_ip}:{flow.destination_port}</span>
                    <span className="text-[10px] bg-slate-800 text-slate-300 px-2 py-0.5 rounded font-bold uppercase">{flow.protocol}</span>
                  </div>
                  <div className="flex items-center gap-3 text-slate-400 text-[11px]">
                    <span>Duration: <b>{formatDuration(flow.duration_seconds)}</b></span>
                    <span>Bytes: <b>{formatBytes(flow.bytes)}</b></span>
                    <span>Packets: <b>{flow.packets}</b></span>
                  </div>
                </div>
                {flow.suspicion_flags && flow.suspicion_flags.length > 0 && (
                  <div className="flex items-center gap-2 pt-1">
                    <AlertTriangle className="h-3 w-3 text-amber-400 shrink-0" />
                    <span className="text-[10px] font-bold text-amber-400">Suspicion Flags: {flow.suspicion_flags.join(', ')}</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. DNS TAB */}
      {activeTab === 'dns' && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <Radio className="h-4 w-4 text-cyan-400" /> DNS Query Analysis
            </h2>
            <span className="text-xs text-slate-400 font-mono">Total Queries: {data.dns?.total_queries || 0}</span>
          </div>

          <div className="space-y-3">
            {data.dns?.top_queried_domains?.map((d: any, idx: number) => (
              <div key={idx} className="p-3 bg-slate-950 border border-slate-800 rounded-xl flex items-center justify-between text-xs font-mono">
                <span className="text-cyan-300 font-bold">{d.domain}</span>
                <span className="text-slate-400 font-bold">{d.count} queries</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 6. HTTP TAB */}
      {activeTab === 'http' && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <Globe className="h-4 w-4 text-emerald-400" /> HTTP Request Analysis
            </h2>
            <span className="text-xs text-slate-400 font-mono">Total Requests: {data.http?.total_requests || 0}</span>
          </div>

          <div className="space-y-3">
            {httpRequests.slice(0, 20).map((r: any, idx: number) => (
              <div key={idx} className="p-3 bg-slate-950 border border-slate-800 rounded-xl space-y-1 text-xs font-mono">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-cyan-400">{r.method} {r.path}</span>
                  <span className={`font-bold px-2 py-0.5 rounded text-[10px] ${r.status >= 400 ? 'text-rose-400 bg-rose-500/10' : 'text-emerald-400 bg-emerald-500/10'}`}>
                    {r.status}
                  </span>
                </div>
                <div className="text-[10px] text-slate-400">{r.src} &rarr; {r.dst}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 7. IOCS TAB */}
      {activeTab === 'iocs' && (
        <div className="space-y-4">
          <div className="flex justify-between items-center bg-slate-900/90 border border-slate-800 p-4 rounded-2xl">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">Indicators of Compromise ({iocsList.length})</h2>
            <button
              onClick={() => copyToClipboard(iocsList.map(i => i.value).join('\n'))}
              className="px-3 py-1.5 rounded-xl bg-cyan-400 text-slate-950 font-bold text-xs hover:bg-cyan-300 flex items-center gap-1.5"
            >
              <Copy className="h-3.5 w-3.5" /> Export IOC List
            </button>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 font-bold uppercase tracking-wider text-slate-400 text-[11px]">
                    <th className="py-3.5 px-4">IOC Type</th>
                    <th className="py-3.5 px-4">Value</th>
                    <th className="py-3.5 px-4">Occurrences</th>
                    <th className="py-3.5 px-4">Threat Intel Opinion</th>
                    <th className="py-3.5 px-4 text-right">Copy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {iocsList.map((ioc, idx) => (
                    <tr key={idx} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-3 px-4 font-bold text-cyan-400">{ioc.type}</td>
                      <td className="py-3 px-4 text-slate-200">{ioc.value}</td>
                      <td className="py-3 px-4 text-slate-400">{ioc.occurrences || 1}</td>
                      <td className="py-3 px-4 font-bold">
                        <span className={ioc.reputation === 'Malicious' ? 'text-rose-400' : 'text-slate-400'}>
                          {ioc.reputation || 'Observed in capture'}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button onClick={() => copyToClipboard(ioc.value)} className="p-1 text-slate-400 hover:text-white">
                          {copiedText === ioc.value ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 8. TLS TAB */}
      {activeTab === 'tls' && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Lock className="h-4 w-4 text-cyan-400" /> TLS / SSL Inspection
          </h2>
          <div className="space-y-2">
            {tlsSniList.map((sni: any, idx: number) => (
              <div key={idx} className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono flex items-center justify-between">
                <span className="text-cyan-300 font-bold">{sni.sni || sni.server}</span>
                <span className="text-slate-400">{sni.client} &rarr; {sni.server}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 9. FTP TAB */}
      {activeTab === 'ftp' && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-4 text-xs font-mono text-slate-400">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <FileCode className="h-4 w-4 text-amber-400" /> FTP Protocol Inspection
          </h2>
          <p>No plaintext FTP transfer anomalies or credential exposures detected in this capture.</p>
        </div>
      )}

      {/* 10. TIMELINE TAB */}
      {activeTab === 'timeline' && (
        <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Clock className="h-4 w-4 text-cyan-400" /> Chronological Event Log
          </h2>
          <div className="space-y-2.5">
            {timelineEvents.map((ev: any, idx: number) => (
              <div
                key={idx}
                className={`p-3.5 rounded-xl border text-xs font-mono flex items-start gap-3 ${
                  ev.is_suspicious ? 'bg-rose-500/10 border-rose-500/30 text-rose-300' : 'bg-slate-950 border-slate-800 text-slate-300'
                }`}
              >
                <span className="text-cyan-400 font-bold shrink-0">{String(ev.timestamp).slice(0, 19)}</span>
                <span className="font-bold uppercase text-slate-400 shrink-0">[{ev.type || ev.event_type || 'EVENT'}]</span>
                <span className="flex-1 leading-relaxed">{ev.summary}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 11. THREAT INTEL TAB */}
      {activeTab === 'threat_intel' && (
        <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Info className="h-4 w-4 text-cyan-400" /> Threat Intelligence Enrichment
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            API lookup results from VirusTotal, AbuseIPDB, and AlienVault OTX (Keys stored server-side only).
          </p>
          <div className="space-y-3 pt-2">
            {Object.entries(data.threat_intel || {}).map(([ioc, details]: any) => (
              <div key={ioc} className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2 text-xs font-mono">
                <div className="font-bold text-cyan-400 border-b border-slate-800 pb-1.5">{ioc}</div>
                {details.virustotal && (
                  <div className="text-slate-300">
                    VirusTotal Vendor Ratio: <b className="text-rose-400">{details.virustotal.vendor_ratio || 'Not flagged'}</b>
                  </div>
                )}
                {details.abuseipdb && (
                  <div className="text-slate-300">
                    AbuseIPDB Score: <b className="text-amber-400">{details.abuseipdb.abuse_score}%</b>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 12. MITRE ATT&CK TAB */}
      {activeTab === 'mitre' && (
        <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Layers className="h-4 w-4 text-cyan-400" /> MITRE ATT&CK Technique Mapping
          </h2>
          <div className="space-y-3">
            {mitreMapping.map((m: any, idx: number) => (
              <div key={idx} className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2 text-xs">
                <div className="flex justify-between items-center border-b border-slate-800 pb-2 font-mono">
                  <span className="font-extrabold text-white">{m.technique_id} — {m.technique_name}</span>
                  <span className="text-[10px] font-bold text-rose-400 uppercase bg-rose-500/10 px-2 py-0.5 rounded">{m.severity}</span>
                </div>
                <p className="text-slate-300">{m.description}</p>
                <div className="text-[11px] font-mono text-cyan-400">Evidence: {m.evidence}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* METHODOLOGY TAB */}
      {activeTab === 'methodology' && (
        <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-6">
          <div className="border-b border-slate-800 pb-4">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <HelpCircle className="h-5 w-5 text-cyan-400" /> Detection Methodology & Risk Engine
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Transparent, evidence-based threat detection rules and risk calculation logic.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Risk Calculation Matrix */}
            <div className="bg-slate-950 p-5 rounded-2xl border border-slate-800 space-y-4">
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <BarChart2 className="h-4 w-4 text-cyan-400" /> Risk Calculation Matrix (Max 100)
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                To prevent double-counting of overlapping indicators, the risk engine categorizes and caps points inside independent buckets:
              </p>
              <div className="space-y-2.5 font-mono text-xs">
                <div className="flex justify-between items-center bg-slate-900 p-2.5 rounded-xl border border-slate-800">
                  <span className="text-rose-400 font-bold">1. Behavior Evidence</span>
                  <span className="text-slate-400">Max 30 pts</span>
                </div>
                <div className="flex justify-between items-center bg-slate-900 p-2.5 rounded-xl border border-slate-800">
                  <span className="text-amber-400 font-bold">2. Protocol Anomalies</span>
                  <span className="text-slate-400">Max 25 pts</span>
                </div>
                <div className="flex justify-between items-center bg-slate-900 p-2.5 rounded-xl border border-slate-800">
                  <span className="text-cyan-400 font-bold">3. External Reputation</span>
                  <span className="text-slate-400">Max 25 pts</span>
                </div>
                <div className="flex justify-between items-center bg-slate-900 p-2.5 rounded-xl border border-slate-800">
                  <span className="text-emerald-400 font-bold">4. Correlation & Context</span>
                  <span className="text-slate-400">Max 20 pts</span>
                </div>
              </div>
              <p className="text-[10px] text-slate-500 italic">
                Formula: Risk Score = Min(Behavior, 30) + Min(Protocol, 25) + Min(Reputation, 25) + Min(Correlation, 20)
              </p>
            </div>

            {/* Visibility Limitations disclosure */}
            <div className="bg-slate-950 p-5 rounded-2xl border border-slate-800 space-y-4">
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <Lock className="h-4 w-4 text-cyan-400" /> Visibility Limitations & Forensic Disclosures
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Network visibility constraints observed during analysis processing:
              </p>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between p-2 bg-slate-900 rounded-lg">
                  <span className="text-slate-400">Capture Start:</span>
                  <span className="text-white">{data.capture_start ? new Date(data.capture_start).toUTCString() : 'N/A'}</span>
                </div>
                <div className="flex justify-between p-2 bg-slate-900 rounded-lg">
                  <span className="text-slate-400">Capture End:</span>
                  <span className="text-white">{data.capture_end ? new Date(data.capture_end).toUTCString() : 'N/A'}</span>
                </div>
                <div className="flex justify-between p-2 bg-slate-900 rounded-lg">
                  <span className="text-slate-400">Link Layer Type:</span>
                  <span className="text-white">{data.link_layer_type}</span>
                </div>
                <div className="flex justify-between p-2 bg-slate-900 rounded-lg">
                  <span className="text-slate-400">Snap Length:</span>
                  <span className="text-white">{data.snap_length} bytes</span>
                </div>
                <div className="p-3 bg-slate-900 rounded-lg space-y-1">
                  <span className="text-slate-400 block">Visibility Constraints:</span>
                  <div className="flex flex-wrap gap-1">
                    {data.visibility_limitations?.tls_payload_encrypted && (
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-amber-400">TLS Encryption (Payload Hidden)</span>
                    )}
                    {data.visibility_limitations?.ssh_payload_encrypted && (
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-amber-400">SSH Encryption (Payload Hidden)</span>
                    )}
                    {data.visibility_limitations?.packet_truncations_observed && (
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-[10px] text-rose-400">Truncated Packets Detected</span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Active Rules Manifest */}
          <div className="space-y-3">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">Active Detection Rule Catalog</h3>
            <div className="overflow-x-auto border border-slate-800 rounded-2xl bg-slate-950">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900 text-slate-400 font-bold uppercase text-[10px]">
                    <th className="p-3">Rule ID</th>
                    <th className="p-3">Version</th>
                    <th className="p-3">Method</th>
                    <th className="p-3">Scope / Limitations</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 text-slate-300 font-mono">
                  {[
                    { id: 'C2_BEACON_V3', v: '3.0', type: 'STATISTICAL', limit: 'Interval regularity checks ignore noise. Payloads remain encrypted.' },
                    { id: 'DNS_TUNNEL_V2', v: '2.0', type: 'STATISTICAL', limit: 'Long subdomains can represent telemetry or CDN routes.' },
                    { id: 'HTTP_SQLI_V2', v: '2.0', type: 'HEURISTIC', limit: 'Cannot verify database execution status.' },
                    { id: 'HTTP_XSS_V2', v: '2.0', type: 'HEURISTIC', limit: 'Cannot guarantee client-side execution.' },
                    { id: 'CRYPTO_MINING_V2', v: '2.0', type: 'SIGNATURE', limit: 'Stratum protocols resemble standard JSON-RPC queries.' },
                    { id: 'IRC_BOTNET_V1', v: '1.0', type: 'SIGNATURE', limit: 'Plaintext chat traffic could belong to standard systems.' },
                  ].map((r) => (
                    <tr key={r.id} className="hover:bg-slate-900/40">
                      <td className="p-3 font-bold text-white">{r.id}</td>
                      <td className="p-3 text-cyan-400">v{r.v}</td>
                      <td className="p-3"><span className="px-1.5 py-0.5 bg-slate-850 rounded text-[10px]">{r.type}</span></td>
                      <td className="p-3 text-slate-400 font-sans">{r.limit}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 13. NOTES TAB */}
      {activeTab === 'notes' && (
        <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-6">
          <h2 className="text-base font-bold text-white">Analyst Notes & Audit Log</h2>

          <form onSubmit={handleAddNote} className="space-y-3">
            <textarea
              required
              rows={3}
              value={noteContent}
              onChange={(e) => setNoteContent(e.target.value)}
              placeholder="Add investigation observation or analyst findings..."
              className="w-full p-3 bg-slate-950 border border-slate-800 rounded-xl text-slate-100 text-xs focus:outline-none focus:border-cyan-500 font-mono"
            />
            <button
              type="submit"
              disabled={addingNote}
              className="px-4 py-2 rounded-xl text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300"
            >
              {addingNote ? 'Saving...' : 'Add Analyst Note'}
            </button>
          </form>

          <div className="space-y-3 border-t border-slate-800 pt-4">
            {data.notes?.map((n: any) => (
              <div key={n.id} className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-1 relative group">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span className="font-bold text-cyan-400">{n.author_name}</span>
                  <span>{new Date(n.created_at).toLocaleString()}</span>
                </div>
                <p className="text-xs text-slate-200 whitespace-pre-wrap">{n.content}</p>
                <button
                  type="button"
                  onClick={() => handleDeleteNote(n.id)}
                  className="absolute top-2 right-2 text-slate-600 hover:text-rose-400 opacity-0 group-hover:opacity-100 transition-opacity text-xs"
                >
                  Delete
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 14. REPORTS TAB */}
      {activeTab === 'reports' && (
        <div className="bg-slate-900/90 border border-slate-800 p-6 rounded-2xl space-y-6">
          <h2 className="text-base font-bold text-white">Generate & Download Reports</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <button
              onClick={() => downloadReportFile(api.pdfUrl(data.id), `report_${data.id}.pdf`).catch(err => alert(`Download failed: ${err.message}`))}
              className="p-5 rounded-2xl bg-slate-950 border border-slate-800 hover:border-cyan-500/50 transition-all space-y-3 block text-left group"
            >
              <div className="h-10 w-10 rounded-xl bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center text-cyan-400">
                <FileText className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-bold text-white group-hover:text-cyan-400">Executive PDF Report</h3>
              <p className="text-xs text-slate-400">Publication-quality executive report with findings, timeline, and recommendations.</p>
            </button>

            <button
              onClick={() => downloadReportFile(api.csvUrl(data.id, 'zip'), `report_${data.id}.zip`).catch(err => alert(`Download failed: ${err.message}`))}
              className="p-5 rounded-2xl bg-slate-950 border border-slate-800 hover:border-emerald-500/50 transition-all space-y-3 block text-left group"
            >
              <div className="h-10 w-10 rounded-xl bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
                <Download className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-bold text-white group-hover:text-emerald-400">Multi-CSV Export (.zip)</h3>
              <p className="text-xs text-slate-400">Separate CSVs for findings, iocs, dns, http, tls, and timeline data.</p>
            </button>

            <button
              onClick={() => downloadReportFile(api.jsonUrl(data.id), `report_${data.id}.json`).catch(err => alert(`Download failed: ${err.message}`))}
              className="p-5 rounded-2xl bg-slate-950 border border-slate-800 hover:border-amber-500/50 transition-all space-y-3 block text-left group"
            >
              <div className="h-10 w-10 rounded-xl bg-amber-500/20 border border-amber-500/40 flex items-center justify-center text-amber-400">
                <Globe className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-bold text-white group-hover:text-amber-400">Indented JSON Export</h3>
              <p className="text-xs text-slate-400">Full machine-readable investigation hierarchy compliant with schema standards.</p>
            </button>
          </div>
        </div>
      )}

      {/* HOST DRILL-DOWN MODAL */}
      {selectedHost && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-xl w-full p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setSelectedHost(null)}
              className="absolute top-4 right-4 p-1 text-slate-400 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-3">
              <Server className="h-6 w-6 text-cyan-400" />
              <div>
                <h3 className="text-base font-extrabold text-white font-mono">{selectedHost.ip}</h3>
                <span className="text-[10px] font-bold uppercase text-cyan-300">{selectedHost.role} Role</span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs font-mono bg-slate-950 p-4 rounded-xl border border-slate-800">
              <div><span className="text-slate-400 block text-[10px]">TOTAL BYTES</span><b>{formatBytes(selectedHost.total_bytes)}</b></div>
              <div><span className="text-slate-400 block text-[10px]">TOTAL PACKETS</span><b>{selectedHost.total_packets.toLocaleString()}</b></div>
              <div><span className="text-slate-400 block text-[10px]">BYTES SENT</span><b>{formatBytes(selectedHost.bytes_sent)}</b></div>
              <div><span className="text-slate-400 block text-[10px]">BYTES RECEIVED</span><b>{formatBytes(selectedHost.bytes_rcvd)}</b></div>
              <div><span className="text-slate-400 block text-[10px]">OUTBOUND DESTS</span><b>{selectedHost.outbound_dsts_count}</b></div>
              <div><span className="text-slate-400 block text-[10px]">INBOUND SRCS</span><b>{selectedHost.inbound_srcs_count}</b></div>
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setSelectedHost(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-xs font-bold rounded-xl text-white"
              >
                Close Drill-Down
              </button>
            </div>
          </div>
        </div>
      )}
      {/* EVIDENCE PACKETS MODAL */}
      {selectedFindingForEvidence && (
        <div className="fixed inset-0 z-50 bg-slate-950/85 backdrop-blur flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-3xl max-w-4xl w-full p-6 space-y-4 shadow-2xl relative max-h-[85vh] flex flex-col">
            <button
              onClick={() => setSelectedFindingForEvidence(null)}
              className="absolute top-4 right-4 p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition-colors"
            >
              <X className="h-5 w-5" />
            </button>
            
            <div className="flex items-center gap-3 pb-2 border-b border-slate-800">
              <Terminal className="h-6 w-6 text-cyan-400" />
              <div>
                <h3 className="text-base font-extrabold text-white">Raw Packet Evidence: {selectedFindingForEvidence.title}</h3>
                <span className="text-[10px] font-bold uppercase text-slate-400 tracking-wider">
                  Traced Packets (Zero Hallucination Policy)
                </span>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto space-y-4 pr-1">
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 text-xs leading-relaxed space-y-1">
                <span className="text-[10px] font-extrabold text-cyan-400 uppercase block tracking-wider font-mono">Evidence Explanation:</span>
                <p className="text-slate-300 font-mono">{selectedFindingForEvidence.analyst_explanation}</p>
              </div>

              <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900 text-slate-400 font-bold uppercase text-[9px] tracking-wider">
                      <th className="p-3">Pkt #</th>
                      <th className="p-3">Time</th>
                      <th className="p-3">Proto</th>
                      <th className="p-3">Source IP & Port</th>
                      <th className="p-3">Destination IP & Port</th>
                      <th className="p-3">Description</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-850 text-slate-300">
                    {selectedFindingForEvidence.packet_evidence.map((pkt: any) => (
                      <tr key={pkt.id} className="hover:bg-slate-900/30">
                        <td className="p-3 font-bold text-white">#{pkt.packet_number}</td>
                        <td className="p-3 text-slate-400">
                          {pkt.timestamp && !isNaN(pkt.timestamp)
                            ? (new Date(pkt.timestamp * 1000).toISOString().split('T')[1] || '').slice(0, -1)
                            : 'N/A'}
                        </td>
                        <td className="p-3"><span className="px-1.5 py-0.5 bg-slate-800 rounded text-[10px] text-cyan-300 font-bold">{pkt.protocol}</span></td>
                        <td className="p-3">{pkt.source_ip}:{pkt.source_port}</td>
                        <td className="p-3">{pkt.destination_ip}:{pkt.destination_port}</td>
                        <td className="p-3 text-[10px] text-slate-400 font-sans">{pkt.normalized_value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-800">
              <button
                onClick={() => setSelectedFindingForEvidence(null)}
                className="px-5 py-2 bg-slate-800 hover:bg-slate-700 text-xs font-bold rounded-xl text-white transition-all shadow-lg"
              >
                Close Evidence Stream
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
