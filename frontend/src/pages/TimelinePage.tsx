import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api } from '../api/client'
import { LoadingSpinner, RiskBadge } from '../components/ui'

interface TimelineEvent {
  timestamp: number
  time_str: string
  protocol: string
  source: string | null
  destination: string | null
  event: string
  severity: string
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'border-red-500',
  High: 'border-orange-500',
  Medium: 'border-yellow-500',
  Low: 'border-blue-500',
  Informational: 'border-gray-500',
}

export default function TimelinePage() {
  const { id } = useParams<{ id: string }>()
  const [events, setEvents] = useState<TimelineEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState('all')

  useEffect(() => {
    if (!id) return
    api.getTimeline(id)
      .then((data: { events: TimelineEvent[] }) => setEvents(data.events))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <LoadingSpinner message="Loading timeline..." />
  if (error) return <div className="text-red-400 text-center py-16">{error}</div>

  const protocols = ['all', ...new Set(events.map((e) => e.protocol))]
  const filtered = filter === 'all' ? events : events.filter((e) => e.protocol === filter)

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Event Timeline</h2>
          <p className="text-sm text-gray-500">{filtered.length} events</p>
        </div>
        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="bg-soc-card border border-soc-border rounded-lg px-3 py-2 text-sm text-gray-200"
        >
          {protocols.map((p) => (
            <option key={p} value={p}>{p === 'all' ? 'All Protocols' : p}</option>
          ))}
        </select>
      </div>

      <div className="card">
        {filtered.length > 0 ? (
          <div className="relative max-h-[600px] overflow-y-auto">
            <div className="absolute left-4 top-0 bottom-0 w-px bg-soc-border" />
            <div className="space-y-4 pl-10">
              {filtered.map((event, i) => (
                <div
                  key={i}
                  className={`relative border-l-2 pl-4 py-2 ${SEVERITY_COLORS[event.severity] || SEVERITY_COLORS.Informational}`}
                >
                  <div className="absolute -left-[5px] top-3 h-2.5 w-2.5 rounded-full bg-soc-accent" />
                  <div className="flex flex-wrap items-center gap-2 mb-1">
                    <span className="font-mono text-sm text-soc-accent">{event.time_str}</span>
                    <span className="text-xs bg-slate-700 px-2 py-0.5 rounded">{event.protocol}</span>
                    <RiskBadge classification={event.severity} />
                  </div>
                  <p className="text-sm text-gray-200">{event.event}</p>
                  {(event.source || event.destination) && (
                    <p className="text-xs text-gray-500 mt-1">
                      {event.source} → {event.destination}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        ) : (
          <p className="text-gray-500 text-center py-8">No timeline events found</p>
        )}
      </div>
    </div>
  )
}
