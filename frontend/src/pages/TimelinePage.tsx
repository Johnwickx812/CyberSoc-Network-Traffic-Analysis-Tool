import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { Clock, Search, Filter, AlertTriangle, Shield, Activity } from 'lucide-react'
import { api } from '../api/client'
import { LoadingSpinner, RiskBadge } from '../components/ui'

interface TimelineEvent {
  timestamp: float
  time_str: string
  protocol: string
  source: string | null
  destination: string | null
  event: string
  severity: string
  phase?: string
  category?: string
}

type float = number

export default function TimelinePage() {
  const { id } = useParams<{ id: string }>()
  const [events, setEvents] = useState<TimelineEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [phaseFilter, setPhaseFilter] = useState('All')

  useEffect(() => {
    if (!id) return
    setLoading(true)
    api.getTimeline(id)
      .then((data: any) => setEvents(data.events || []))
      .catch((e: any) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <LoadingSpinner message="Constructing Incident Timeline..." />
  if (error) return <div className="text-red-400 text-center py-16 font-mono">{error}</div>

  const phases = ['All', 'DNS', 'Connection', 'HTTP', 'Download', 'TLS', 'Authentication', 'Exfiltration']

  const filteredEvents = events.filter((e) => {
    const matchesPhase = phaseFilter === 'All' || e.phase === phaseFilter || e.protocol === phaseFilter
    const matchesSearch = !search || e.event.toLowerCase().includes(search.toLowerCase()) || (e.source && e.source.includes(search)) || (e.destination && e.destination.includes(search))
    return matchesPhase && matchesSearch
  })

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-900/60 p-5 rounded-xl border border-slate-800 backdrop-blur-md">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Clock className="h-5 w-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">Chronological Incident Timeline</h2>
          </div>
          <p className="text-xs text-slate-400 font-mono">{events.length} Sequenced Network & Protocol Events</p>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex gap-1 overflow-x-auto border-b border-slate-800 pb-px flex-1">
          {phases.map((p) => (
            <button
              key={p}
              onClick={() => setPhaseFilter(p)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-t-lg transition-colors whitespace-nowrap ${
                phaseFilter === p
                  ? 'bg-slate-800 text-cyan-400 border-b-2 border-cyan-400'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900/40'
              }`}
            >
              {p}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-64">
          <Search className="h-4 w-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search timeline events..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-white placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Timeline Event Stream */}
      <div className="card">
        {filteredEvents.length > 0 ? (
          <div className="relative border-l-2 border-slate-800 ml-4 pl-6 space-y-6 max-h-[600px] overflow-y-auto py-2 pr-2">
            {filteredEvents.map((evt, idx) => (
              <div key={idx} className="relative group">
                <div className={`absolute -left-[31px] top-1.5 h-3.5 w-3.5 rounded-full border-2 bg-slate-950 ${
                  evt.severity === 'Critical' || evt.severity === 'High' ? 'border-red-500 bg-red-500/20' : 'border-cyan-500 bg-cyan-500/20'
                }`} />
                <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800/80 hover:border-slate-700 transition-colors">
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-cyan-400 font-bold">{evt.time_str}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 font-semibold">{evt.protocol}</span>
                      {evt.phase && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                          {evt.phase}
                        </span>
                      )}
                    </div>
                    <RiskBadge classification={evt.severity} />
                  </div>

                  <p className="text-sm font-semibold text-slate-100 font-mono mb-1">{evt.event}</p>

                  {(evt.source || evt.destination) && (
                    <div className="text-xs font-mono text-slate-500 flex items-center gap-2 mt-2">
                      <span>FLOW: {evt.source || 'any'} → {evt.destination || 'any'}</span>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-slate-500 text-center py-12 text-xs">No matching timeline events found</p>
        )}
      </div>
    </div>
  )
}
