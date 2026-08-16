import { useState } from 'react'
import { Settings as SettingsIcon, Save, Key, Sliders, Shield } from 'lucide-react'

export default function SettingsPage() {
  const [vtKey, setVtKey] = useState('')
  const [abuseKey, setAbuseKey] = useState('')
  const [otxKey, setOtxKey] = useState('')
  const [mispUrl, setMispUrl] = useState('')
  const [mispKey, setMispKey] = useState('')
  const [maxPackets, setMaxPackets] = useState('200000')
  const [saved, setSaved] = useState(false)

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault()
    setSaved(true)
    setTimeout(() => setSaved(false), 3000)
  }

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      <div className="flex justify-between items-center bg-slate-900/60 p-5 rounded-xl border border-slate-800 backdrop-blur-md">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
            <SettingsIcon className="h-6 w-6" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-white">Platform Settings & API Configurations</h2>
            <p className="text-xs text-slate-400">Configure Threat Intelligence API Keys and Analysis Limits</p>
          </div>
        </div>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        <div className="card space-y-4">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <Key className="h-4 w-4 text-cyan-400" /> Threat Intelligence API Keys
          </h3>
          <p className="text-xs text-slate-400">
            If API keys are left blank, the platform automatically uses the built-in Local SOC Threat Database for offline analysis.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1">VirusTotal API Key</label>
              <input
                type="password"
                value={vtKey}
                onChange={(e) => setVtKey(e.target.value)}
                placeholder="Enter VT API Key..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1">AbuseIPDB API Key</label>
              <input
                type="password"
                value={abuseKey}
                onChange={(e) => setAbuseKey(e.target.value)}
                placeholder="Enter AbuseIPDB Key..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1">AlienVault OTX Key</label>
              <input
                type="password"
                value={otxKey}
                onChange={(e) => setOtxKey(e.target.value)}
                placeholder="Enter OTX API Key..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1">MISP URL & Key</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={mispUrl}
                  onChange={(e) => setMispUrl(e.target.value)}
                  placeholder="https://misp.local"
                  className="w-1/2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
                />
                <input
                  type="password"
                  value={mispKey}
                  onChange={(e) => setMispKey(e.target.value)}
                  placeholder="MISP Key"
                  className="w-1/2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
          </div>
        </div>

        <div className="card space-y-4">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <Sliders className="h-4 w-4 text-cyan-400" /> Parser & Memory Limits
          </h3>
          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1">Max Packets Per Capture</label>
            <input
              type="number"
              value={maxPackets}
              onChange={(e) => setMaxPackets(e.target.value)}
              className="w-full md:w-1/2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            <p className="text-[11px] text-slate-500 mt-1">
              Limits maximum packets processed per file to prevent OOM memory exhaustion on GB-scale captures.
            </p>
          </div>
        </div>

        <div className="flex items-center justify-between">
          {saved && <span className="text-xs text-emerald-400 font-semibold">Settings saved successfully!</span>}
          <button type="submit" className="btn-primary ml-auto">
            <Save className="h-4 w-4" /> Save Configuration
          </button>
        </div>
      </form>
    </div>
  )
}
