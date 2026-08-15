import { useState, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { Upload, FileWarning, CheckCircle } from 'lucide-react'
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
    if (!ext.endsWith('.pcap') && !ext.endsWith('.pcapng')) {
      setError('Only .pcap and .pcapng files are supported')
      return
    }
    if (file.size > 500 * 1024 * 1024) {
      setError('File exceeds 500 MB limit')
      return
    }

    setError('')
    setUploading(true)
    setProgress('Uploading...')

    try {
      const result = await api.upload(file)
      setProgress('Analyzing capture...')
      await pollUntilComplete(result.analysis_id, setProgress)
      navigate(`/dashboard/${result.analysis_id}`)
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
    return <LoadingSpinner message={progress || 'Processing PCAP file...'} />
  }

  return (
    <div className="max-w-2xl mx-auto">
      <div className="text-center mb-8">
        <h2 className="text-3xl font-bold text-white mb-2">Upload PCAP File</h2>
        <p className="text-gray-400">
          Upload a network capture for automated threat analysis, IOC extraction, and reporting.
        </p>
      </div>

      <div
        onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        className={`card border-2 border-dashed transition-colors cursor-pointer ${
          dragging ? 'border-soc-accent bg-soc-accent/5' : 'border-soc-border hover:border-gray-500'
        }`}
        onClick={() => document.getElementById('file-input')?.click()}
      >
        <div className="flex flex-col items-center gap-4 py-12">
          <Upload className="h-16 w-16 text-gray-500" />
          <div className="text-center">
            <p className="text-lg font-medium text-white">Drop PCAP file here</p>
            <p className="text-sm text-gray-500 mt-1">or click to browse (.pcap, .pcapng — max 500 MB)</p>
          </div>
          <input
            id="file-input"
            type="file"
            accept=".pcap,.pcapng"
            className="hidden"
            onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
          />
        </div>
      </div>

      {error && (
        <div className="mt-4 flex items-center gap-2 text-red-400 bg-red-900/20 border border-red-800 rounded-lg p-4">
          <FileWarning className="h-5 w-5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="mt-8 grid grid-cols-1 sm:grid-cols-3 gap-4">
        {[
          { title: 'Network Analysis', desc: 'Protocols, hosts, conversations' },
          { title: 'Threat Hunting', desc: 'Beaconing, C2, exfiltration' },
          { title: 'IOC Extraction', desc: 'IPs, domains, hashes, URLs' },
        ].map((f) => (
          <div key={f.title} className="card text-center">
            <CheckCircle className="h-6 w-6 text-soc-success mx-auto mb-2" />
            <h3 className="font-semibold text-white text-sm">{f.title}</h3>
            <p className="text-xs text-gray-500 mt-1">{f.desc}</p>
          </div>
        ))}
      </div>
    </div>
  )
}
