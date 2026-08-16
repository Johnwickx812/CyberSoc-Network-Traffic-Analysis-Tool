import { useState, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { Upload, FileWarning, CheckCircle, Shield, Radio, Activity, Cpu } from 'lucide-react'
import { api, pollUntilComplete } from '../api/client'
import { LoadingSpinner } from '../components/ui'

export default function UploadPage() {
  const navigate = useNavigate()
  const [dragging, setDragging] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [progress, setProgress] = useState('')
  const [error, setError] = useState('')

  const handleFile = useCallback(async (file: File) => {
    const ext = file.name.toLowerCase()
    if (!ext.endsWith('.pcap') && !ext.endsWith('.pcapng') && !ext.endsWith('.cap') && !ext.endsWith('.gz')) {
      setError('Only .pcap, .pcapng, .cap, and .gz capture files are supported')
      return
    }
    if (file.size > 2 * 1024 * 1024 * 1024) {
      setError('File exceeds 2 GB size limit')
      return
    }

    setError('')
    setUploading(true)
    setProgress('Uploading capture to SOC engine...')

    try {
      const result = await api.upload(file)
      setProgress('Streaming PCAP packets & executing threat analyzers...')
      await pollUntilComplete(result.investigation_id, (status) => setProgress(`Analysis Status: ${status.toUpperCase()}`))
      navigate(`/investigations/${result.investigation_id}`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed')
    } finally {
      setUploading(false)
      setProgress('')
    }
  }, [navigate])

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault()
      setDragging(false)
      const file = e.dataTransfer.files[0]
      if (file) handleFile(file)
    },
    [handleFile],
  )

  if (uploading) {
    return (
      <div className="max-w-xl mx-auto py-16 text-center space-y-6">
        <LoadingSpinner message={progress || 'Processing capture file...'} />
        <div className="card space-y-3 max-w-md mx-auto text-left border border-cyan-500/30">
          <div className="text-xs font-bold text-cyan-400 uppercase tracking-wider">Automated Analysis Pipeline</div>
          <div className="space-y-2 text-xs font-mono text-slate-300">
            <div className="flex items-center gap-2">
              <CheckCircle className="h-3.5 w-3.5 text-emerald-400" />
              <span>Streaming Packet Parsing (Line-by-Line)</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle className="h-3.5 w-3.5 text-emerald-400" />
              <span>TCP Scans, Web & DNS Threat Hunters</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle className="h-3.5 w-3.5 text-emerald-400" />
              <span>Pluggable Threat Intel & Offline DB Enrichment</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle className="h-3.5 w-3.5 text-emerald-400" />
              <span>PDF / JSON / CSV Report Generation</span>
            </div>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="max-w-3xl mx-auto space-y-8">
      <div className="text-center space-y-2">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
          <Shield className="h-3.5 w-3.5" /> SOC PCAP Forensic Platform
        </div>
        <h2 className="text-3xl font-extrabold text-white tracking-tight">Network Capture Threat Inspection</h2>
        <p className="text-sm text-slate-400 max-w-xl mx-auto">
          Upload any network capture file (.pcap, .pcapng, .cap, .gz) for instant threat hunting, port scan detection, web attack analysis, and SOC reports.
        </p>
      </div>

      <div
        onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        className={`card border-2 border-dashed transition-all cursor-pointer p-10 ${
          dragging ? 'border-cyan-500 bg-cyan-500/10 scale-[1.01]' : 'border-slate-800 hover:border-slate-600 bg-slate-900/60'
        }`}
        onClick={() => document.getElementById('file-input')?.click()}
      >
        <div className="flex flex-col items-center gap-4 text-center">
          <div className="h-16 w-16 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shadow-xl shadow-cyan-500/10">
            <Upload className="h-8 w-8" />
          </div>
          <div>
            <p className="text-base font-bold text-white">Drag & drop your PCAP file here</p>
            <p className="text-xs text-slate-500 mt-1">or click to browse (.pcap, .pcapng, .cap, .gz — up to 2 GB)</p>
          </div>
          <button type="button" className="btn-primary text-xs mt-2 pointer-events-none">
            Select File from Device
          </button>
          <input
            id="file-input"
            type="file"
            accept=".pcap,.pcapng,.cap,.gz"
            className="hidden"
            onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
          />
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-3 text-red-400 bg-red-950/40 border border-red-800 rounded-xl p-4 text-xs font-mono">
          <FileWarning className="h-5 w-5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        {[
          { title: 'Streaming Engine', desc: 'Line-by-line low-memory parsing for GB captures', icon: Activity },
          { title: 'Advanced Detection', desc: 'Port scans, Web attacks, C2 beaconing, LotL binaries', icon: Cpu },
          { title: 'Multi-Format Reports', desc: 'Analyst-friendly PDF, JSON, and CSV exports', icon: Radio },
        ].map((f) => {
          const Icon = f.icon
          return (
            <div key={f.title} className="card p-4 text-left">
              <Icon className="h-5 w-5 text-cyan-400 mb-2" />
              <h3 className="font-bold text-white text-xs mb-1">{f.title}</h3>
              <p className="text-[11px] text-slate-400 leading-normal">{f.desc}</p>
            </div>
          )
        })}
      </div>
    </div>
  )
}

