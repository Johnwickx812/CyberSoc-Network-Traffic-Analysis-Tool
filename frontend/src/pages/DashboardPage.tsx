import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Shield, AlertTriangle, CheckCircle2, Activity, Upload, ArrowRight, Clock, FileText, Lock } from 'lucide-react'
import { api, DashboardOverview } from '../api/client'

export default function DashboardPage() {
  const [data, setData] = useState<DashboardOverview | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    api
      .getDashboardOverview()
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="animate-spin h-8 w-8 border-2 border-cyan-400 border-t-transparent rounded-full" />
      </div>
    )
  }

  if (error || !data) {
    return (
      <div className="bg-rose-500/10 border border-rose-500/30 rounded-2xl p-6 text-center text-rose-400">
        <p className="font-semibold text-sm">Failed to load SOC overview dashboard</p>
        <p className="text-xs text-slate-400 mt-1">{error}</p>
      </div>
    )
  }

  return (
    <div className="space-y-8">
      {/* Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/80 border border-slate-800 p-6 rounded-2xl backdrop-blur">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono font-bold uppercase tracking-wider mb-1">
            <Activity className="h-4 w-4" /> Live Platform Overview
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">SOC Security Operations Center</h1>
          <p className="text-xs text-slate-400 mt-1">Real-time telemetry, threat findings, and historical PCAP investigations</p>
        </div>
        <Link
          to="/"
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-400 text-slate-950 font-semibold text-xs hover:bg-cyan-300 transition-all shadow-lg shadow-cyan-500/20"
        >
          <Upload className="h-4 w-4" /> New Investigation
        </Link>
      </div>

      {/* Top Metrics Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl">
          <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase tracking-wider">
            Total Investigations <FileText className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-white">{data.total_investigations}</div>
          <div className="mt-1 text-[11px] text-slate-500">{data.investigations_today} initiated today</div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl">
          <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase tracking-wider">
            Critical Alerts <AlertTriangle className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-rose-400">{data.critical_findings_count}</div>
          <div className="mt-1 text-[11px] text-slate-500">Requires immediate analyst review</div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl">
          <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase tracking-wider">
            High Risk PCAPs <Shield className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-amber-400">{data.high_risk_investigations}</div>
          <div className="mt-1 text-[11px] text-slate-500">Score &ge; 75 / 100</div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl">
          <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase tracking-wider">
            Completed Analyses <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-emerald-400">{data.completed_analyses}</div>
          <div className="mt-1 text-[11px] text-slate-500">{data.active_analyses} currently processing</div>
        </div>
      </div>

      {/* Grid: Recent Investigations & Recent Critical Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Investigations */}
        <div className="bg-slate-900/80 border border-slate-800 p-6 rounded-2xl space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-white tracking-wide">Recent Investigations</h2>
            <Link to="/investigations" className="text-xs font-semibold text-cyan-400 hover:underline flex items-center gap-1">
              View All <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {data.recent_investigations.length === 0 ? (
            <div className="text-center py-8 text-xs text-slate-500">
              No investigations created yet. Upload a PCAP to begin.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/60">
              {data.recent_investigations.map((inv) => {
                const isHigh = inv.risk_score >= 75
                const isMed = inv.risk_score >= 40 && inv.risk_score < 75
                return (
                  <Link
                    key={inv.id}
                    to={`/investigations/${inv.id}`}
                    className="py-3 flex items-center justify-between hover:bg-slate-800/30 px-2 rounded-lg transition-colors group"
                  >
                    <div>
                      <h3 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-400 transition-colors">
                        {inv.title}
                      </h3>
                      <p className="text-[11px] text-slate-500 mt-0.5 font-mono">{inv.filename}</p>
                    </div>

                    <div className="flex items-center gap-3">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                          isHigh
                            ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                            : isMed
                            ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                            : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                        }`}
                      >
                        {inv.risk_classification} ({inv.risk_score.toFixed(0)})
                      </span>
                    </div>
                  </Link>
                )
              })}
            </div>
          )}
        </div>

        {/* Recent Critical Alerts */}
        <div className="bg-slate-900/80 border border-slate-800 p-6 rounded-2xl space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-white tracking-wide">High Confidence Detections</h2>
            <span className="text-xs text-slate-500 font-mono">Evidence-Based</span>
          </div>

          {data.recent_alerts.length === 0 ? (
            <div className="text-center py-8 text-xs text-slate-500">
              No active security alerts recorded.
            </div>
          ) : (
            <div className="space-y-2.5">
              {data.recent_alerts.map((alert) => (
                <div key={alert.id} className="p-3 bg-slate-950 border border-slate-800 rounded-xl space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-rose-400 flex items-center gap-1.5">
                      <AlertTriangle className="h-3.5 w-3.5" /> {alert.title}
                    </span>
                    <span className="text-[10px] text-slate-400 font-mono uppercase">{alert.confidence}</span>
                  </div>
                  {alert.source_ip && alert.destination_ip && (
                    <p className="text-[11px] text-slate-400 font-mono">
                      Source: {alert.source_ip} &rarr; Target: {alert.destination_ip}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
