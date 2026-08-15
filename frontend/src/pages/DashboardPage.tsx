import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, CartesianGrid,
} from 'recharts'
import { Download, AlertTriangle, Network, Shield } from 'lucide-react'
import { api, DashboardResponse } from '../api/client'
import { RiskBadge, StatCard, LoadingSpinner } from '../components/ui'

const PIE_COLORS = ['#3b82f6', '#22c55e', '#f59e0b', '#ef4444', '#8b5cf6', '#06b6d4']

export default function DashboardPage() {
  const { id } = useParams<{ id: string }>()
  const [data, setData] = useState<DashboardResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!id) return
    setLoading(true)
    api.getDashboard(id)
      .then(setData)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <LoadingSpinner message="Loading dashboard..." />
  if (error) return <div className="text-red-400 text-center py-16">{error}</div>
  if (!data) return null

  const dash = data.dashboard as Record<string, unknown>
  const topTalkers = (dash.top_talkers as Array<{ host: string; bytes: number }>) || []
  const topProtocols = (dash.top_protocols as Array<{ protocol: string; count: number }>) || []
  const dnsDomains = (dash.dns_top_domains as Array<{ domain: string; count: number }>) || []
  const malwareFindings = (dash.malware_findings as Array<Record<string, string>>) || []

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Analysis Dashboard</h2>
          <p className="text-sm text-gray-500">{data.filename}</p>
        </div>
        <div className="flex items-center gap-3">
          <RiskBadge classification={data.risk_classification} score={data.risk_score} size="lg" />
          <a href={api.pdfUrl(id!)} className="btn-secondary flex items-center gap-2">
            <Download className="h-4 w-4" /> PDF
          </a>
        </div>
      </div>

      {data.executive_summary && (
        <div className="card border-l-4 border-l-soc-accent">
          <h3 className="text-sm font-semibold text-gray-400 mb-2">Executive Summary</h3>
          <p className="text-gray-200 leading-relaxed">{data.executive_summary}</p>
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard title="Total Packets" value={(dash.total_packets as number)?.toLocaleString() || '0'} icon={<Network className="h-5 w-5" />} />
        <StatCard title="Total Bytes" value={formatBytes(dash.total_bytes as number)} />
        <StatCard title="Unique Hosts" value={dash.unique_hosts as number || 0} />
        <StatCard title="Duration" value={`${dash.duration || 0}s`} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Top Talkers</h3>
          {topTalkers.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={topTalkers.slice(0, 8)}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="host" tick={{ fill: '#94a3b8', fontSize: 11 }} angle={-30} textAnchor="end" height={60} />
                <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155' }} />
                <Bar dataKey="bytes" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <p className="text-gray-500 text-sm">No talker data available</p>
          )}
        </div>

        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Protocol Distribution</h3>
          {topProtocols.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie
                  data={topProtocols.slice(0, 6)}
                  dataKey="count"
                  nameKey="protocol"
                  cx="50%"
                  cy="50%"
                  outerRadius={90}
                  label={({ protocol, count }) => `${protocol}: ${count}`}
                >
                  {topProtocols.slice(0, 6).map((_, i) => (
                    <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155' }} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <p className="text-gray-500 text-sm">No protocol data available</p>
          )}
        </div>
      </div>

      {dnsDomains.length > 0 && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Top DNS Queries</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={dnsDomains.slice(0, 10)} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} />
              <YAxis dataKey="domain" type="category" tick={{ fill: '#94a3b8', fontSize: 10 }} width={180} />
              <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155' }} />
              <Bar dataKey="count" fill="#22c55e" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
            <AlertTriangle className="h-5 w-5 text-soc-warning" /> Malware Findings
          </h3>
          {malwareFindings.length > 0 ? (
            <div className="space-y-3 max-h-80 overflow-y-auto">
              {malwareFindings.map((f, i) => (
                <div key={i} className="border border-soc-border rounded-lg p-3">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-sm font-medium text-white">{f.category}</span>
                    <RiskBadge classification={f.confidence} />
                  </div>
                  <p className="text-xs text-gray-400">{f.description}</p>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-gray-500 text-sm">No malware indicators detected</p>
          )}
        </div>

        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
            <Shield className="h-5 w-5 text-soc-accent" /> HTTP & TLS Summary
          </h3>
          <div className="space-y-3">
            <SummaryRow label="HTTP Requests" value={dash.http_total_requests as number} />
            <SummaryRow label="Suspicious URLs" value={dash.http_suspicious_count as number} />
            <SummaryRow label="TLS SNI Count" value={dash.tls_sni_count as number} />
            <SummaryRow label="Malware Findings" value={dash.malware_findings_count as number} />
          </div>
          <div className="mt-4 flex gap-2">
            <Link to={`/ioc/${id}`} className="btn-secondary text-sm">View IOCs</Link>
            <Link to={`/timeline/${id}`} className="btn-secondary text-sm">View Timeline</Link>
          </div>
        </div>
      </div>
    </div>
  )
}

function SummaryRow({ label, value }: { label: string; value: number | undefined }) {
  return (
    <div className="flex justify-between items-center py-2 border-b border-soc-border last:border-0">
      <span className="text-sm text-gray-400">{label}</span>
      <span className="text-sm font-semibold text-white">{value ?? 0}</span>
    </div>
  )
}

function formatBytes(bytes: number | undefined): string {
  if (!bytes) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1048576).toFixed(1)} MB`
}
