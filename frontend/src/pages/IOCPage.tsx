import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { Download, Copy, Check } from 'lucide-react'
import { api } from '../api/client'
import { LoadingSpinner } from '../components/ui'

interface IOCData {
  ips: string[]
  domains: string[]
  urls: string[]
  emails: string[]
  hashes: { md5: string[]; sha1: string[]; sha256: string[] }
  file_names: string[]
  total_iocs: number
}

export default function IOCPage() {
  const { id } = useParams<{ id: string }>()
  const [iocs, setIocs] = useState<IOCData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)
  const [activeTab, setActiveTab] = useState('ips')

  useEffect(() => {
    if (!id) return
    api.getIOCs(id)
      .then(setIocs)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <LoadingSpinner message="Loading IOCs..." />
  if (error) return <div className="text-red-400 text-center py-16">{error}</div>
  if (!iocs) return null

  const tabs = [
    { key: 'ips', label: 'IPs', data: iocs.ips },
    { key: 'domains', label: 'Domains', data: iocs.domains },
    { key: 'urls', label: 'URLs', data: iocs.urls },
    { key: 'emails', label: 'Emails', data: iocs.emails },
    { key: 'hashes', label: 'Hashes', data: [...iocs.hashes.md5, ...iocs.hashes.sha1, ...iocs.hashes.sha256] },
    { key: 'files', label: 'Files', data: iocs.file_names },
  ]

  const activeData = tabs.find((t) => t.key === activeTab)?.data || []

  const copyAll = () => {
    navigator.clipboard.writeText(activeData.join('\n'))
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Indicators of Compromise</h2>
          <p className="text-sm text-gray-500">{iocs.total_iocs} total indicators extracted</p>
        </div>
        <div className="flex gap-2">
          <button onClick={copyAll} className="btn-secondary flex items-center gap-2">
            {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            Copy
          </button>
          <a href={api.csvUrl(id!)} className="btn-primary flex items-center gap-2">
            <Download className="h-4 w-4" /> Export CSV
          </a>
        </div>
      </div>

      <div className="flex gap-1 overflow-x-auto border-b border-soc-border pb-px">
        {tabs.map((tab) => (
          <button
            key={tab.key}
            onClick={() => setActiveTab(tab.key)}
            className={`px-4 py-2 text-sm font-medium rounded-t-lg transition-colors whitespace-nowrap ${
              activeTab === tab.key
                ? 'bg-soc-card text-soc-accent border-b-2 border-soc-accent'
                : 'text-gray-400 hover:text-white'
            }`}
          >
            {tab.label} ({tab.data.length})
          </button>
        ))}
      </div>

      <div className="card">
        {activeData.length > 0 ? (
          <div className="max-h-[500px] overflow-y-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-gray-500 border-b border-soc-border">
                  <th className="pb-2 pr-4">#</th>
                  <th className="pb-2">Value</th>
                </tr>
              </thead>
              <tbody>
                {activeData.map((item, i) => (
                  <tr key={i} className="border-b border-soc-border/50 hover:bg-slate-800/50">
                    <td className="py-2 pr-4 text-gray-600">{i + 1}</td>
                    <td className="py-2 font-mono text-gray-200 break-all">{item}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-gray-500 text-center py-8">No {activeTab} indicators found</p>
        )}
      </div>
    </div>
  )
}
