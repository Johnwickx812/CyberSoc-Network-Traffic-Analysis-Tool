import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { Download, Copy, Check, Search, Filter } from 'lucide-react'
import { api, downloadReportFile } from '../api/client'
import { LoadingSpinner } from '../components/ui'

interface IOCData {
  ips: string[]
  domains: string[]
  urls: string[]
  emails: string[]
  hashes: { md5: string[]; sha1: string[]; sha256: string[] }
  file_names: string[]
  user_agents?: string[]
  ja3_fingerprints?: string[]
  registry_references?: string[]
  cve_ids?: string[]
  total_iocs: number
}

export default function IOCPage() {
  const { id } = useParams<{ id: string }>()
  const [iocs, setIocs] = useState<IOCData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)
  const [activeTab, setActiveTab] = useState('ips')
  const [search, setSearch] = useState('')

  useEffect(() => {
    if (!id) return
    setLoading(true)
    api.getIOCs(id)
      .then((res: any) => setIocs(res as IOCData))
      .catch((e: any) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <LoadingSpinner message="Extracting Indicators of Compromise..." />
  if (error) return <div className="text-red-400 text-center py-16 font-mono">{error}</div>
  if (!iocs) return null

  const tabs = [
    { key: 'ips', label: 'IP Addresses', data: iocs.ips || [] },
    { key: 'domains', label: 'Domains', data: iocs.domains || [] },
    { key: 'urls', label: 'URLs', data: iocs.urls || [] },
    { key: 'emails', label: 'Emails', data: iocs.emails || [] },
    { key: 'hashes', label: 'Hashes', data: [...(iocs.hashes?.md5 || []), ...(iocs.hashes?.sha1 || []), ...(iocs.hashes?.sha256 || [])] },
    { key: 'files', label: 'Files', data: iocs.file_names || [] },
    { key: 'agents', label: 'User Agents', data: iocs.user_agents || [] },
    { key: 'ja3', label: 'JA3 Hashes', data: iocs.ja3_fingerprints || [] },
    { key: 'cve', label: 'CVEs', data: iocs.cve_ids || [] },
  ]

  const rawActiveData = tabs.find((t) => t.key === activeTab)?.data || []
  const activeData = search
    ? rawActiveData.filter((item) => item.toLowerCase().includes(search.toLowerCase()))
    : rawActiveData

  const copyAll = () => {
    navigator.clipboard.writeText(activeData.join('\n'))
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-900/60 p-5 rounded-xl border border-slate-800 backdrop-blur-md">
        <div>
          <h2 className="text-xl font-bold text-white">Indicators of Compromise (IOCs)</h2>
          <p className="text-xs text-slate-400 font-mono">{iocs.total_iocs || 0} Total Extracted Artifacts</p>
        </div>
        <div className="flex gap-2">
          <button onClick={copyAll} className="btn-secondary">
            {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
            Copy Category
          </button>
          <button
            onClick={() =>
              downloadReportFile(api.csvUrl(id!, 'iocs'), `iocs_${id}.csv`).catch((err) =>
                alert(`Download failed: ${err.message}`),
              )
            }
            className="btn-primary"
          >
            <Download className="h-4 w-4" /> Export CSV
          </button>
        </div>
      </div>

      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex gap-1 overflow-x-auto border-b border-slate-800 pb-px flex-1">
          {tabs.map((tab) => (
            <button
              key={tab.key}
              onClick={() => setActiveTab(tab.key)}
              className={`px-3 py-2 text-xs font-semibold rounded-t-lg transition-colors whitespace-nowrap ${
                activeTab === tab.key
                  ? 'bg-slate-800 text-cyan-400 border-b-2 border-cyan-400'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900/40'
              }`}
            >
              {tab.label} ({tab.data.length})
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-64">
          <Search className="h-4 w-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search IOCs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="card">
        {activeData.length > 0 ? (
          <div className="max-h-[500px] overflow-y-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-400 border-b border-slate-800">
                  <th className="pb-2 pr-4 w-12">#</th>
                  <th className="pb-2">Artifact Value</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50 font-mono">
                {activeData.map((item, i) => (
                  <tr key={i} className="hover:bg-slate-800/40">
                    <td className="py-2.5 pr-4 text-slate-600 font-bold">{i + 1}</td>
                    <td className="py-2.5 text-slate-200 break-all">{item}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-slate-500 text-center py-12 text-xs">No matching {activeTab} indicators found</p>
        )}
      </div>
    </div>
  )
}
