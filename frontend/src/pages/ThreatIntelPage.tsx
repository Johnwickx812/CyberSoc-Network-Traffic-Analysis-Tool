import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api, InvestigationDetail } from '../api/client'
import { LoadingSpinner, RiskBadge } from '../components/ui'
import { Radio, ShieldAlert, CheckCircle, ExternalLink } from 'lucide-react'

export default function ThreatIntelPage() {
  const { id } = useParams<{ id: string }>()
  const [data, setData] = useState<InvestigationDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!id) return
    setLoading(true)
    api.getDashboard(id)
      .then(setData)
      .catch((e: any) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <LoadingSpinner message="Loading Threat Intelligence Results..." />
  if (error) return <div className="text-red-400 text-center py-16 font-mono">{error}</div>
  if (!data) return null

  const ti = (data.threat_intel as Record<string, any>) || {}
  const results = ti.results || {}
  const providersUsed = ti.providers_used || ['Local SOC Intel DB', 'VirusTotal', 'AbuseIPDB', 'AlienVault OTX', 'URLHaus', 'ThreatFox']

  const iocList = Object.entries(results).map(([ioc, val]: [string, any]) => ({
    ioc,
    ...val,
  }))

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center bg-slate-900/60 p-5 rounded-xl border border-slate-800 backdrop-blur-md">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Radio className="h-5 w-5 text-emerald-400" />
            <h2 className="text-xl font-bold text-white">Threat Intelligence Analysis</h2>
          </div>
          <p className="text-xs text-slate-400 font-mono">
            {ti.total_checked || 0} Indicators Checked • {ti.malicious_count || 0} Flagged Malicious
          </p>
        </div>
      </div>

      {/* Provider Status Badges */}
      <div className="card">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Configured Threat Intel Feeds & Providers</h3>
        <div className="flex flex-wrap gap-2">
          {providersUsed.map((p: string, idx: number) => (
            <div key={idx} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-semibold text-slate-200">
              <CheckCircle className="h-3.5 w-3.5 text-emerald-400" />
              {p}
            </div>
          ))}
        </div>
      </div>

      {/* Results Table */}
      <div className="card">
        <h3 className="text-sm font-bold text-white mb-4 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-amber-400" /> Indicator Reputation & Confidence Summary
        </h3>
        {iocList.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-400 border-b border-slate-800">
                  <th className="pb-3">Indicator (IOC)</th>
                  <th className="pb-3">Type</th>
                  <th className="pb-3">Reputation</th>
                  <th className="pb-3">Confidence Score</th>
                  <th className="pb-3">Sources</th>
                  <th className="pb-3">Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {iocList.map((item, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/40">
                    <td className="py-3 text-cyan-400 font-bold">{item.ioc}</td>
                    <td className="py-3 text-slate-400 uppercase text-[10px]">{item.ioc_type}</td>
                    <td className="py-3">
                      {item.malicious ? (
                        <span className="px-2 py-0.5 rounded text-[10px] bg-red-500/20 text-red-400 border border-red-500/30">MALICIOUS</span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">BENIGN</span>
                      )}
                    </td>
                    <td className="py-3 font-bold text-white">{(item.confidence * 100).toFixed(0)}%</td>
                    <td className="py-3 text-slate-300">
                      {(item.sources || []).map((s: any) => s.source).join(', ') || 'Local DB'}
                    </td>
                    <td className="py-3 font-sans text-slate-300">{item.assessment}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-slate-500 text-sm py-8 text-center">No threat intel lookups recorded.</p>
        )}
      </div>
    </div>
  )
}
