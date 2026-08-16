import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Search, Filter, Trash2, Edit3, Shield, ArrowUpDown, ChevronLeft, ChevronRight, FileText, CheckCircle2, Clock, AlertTriangle } from 'lucide-react'
import { api, InvestigationListItem } from '../api/client'

export default function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<InvestigationListItem[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [riskFilter, setRiskFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [loading, setLoading] = useState(true)

  // Modal for editing title
  const [editInv, setEditInv] = useState<InvestigationListItem | null>(null)
  const [newTitle, setNewTitle] = useState('')

  const fetchInvestigations = () => {
    setLoading(true)
    api
      .getInvestigations({
        search: search.trim() || undefined,
        risk: riskFilter || undefined,
        status: statusFilter || undefined,
        page,
        limit: 15,
      })
      .then((res) => {
        setInvestigations(res.items)
        setTotal(res.total)
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    fetchInvestigations()
  }, [page, riskFilter, statusFilter])

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setPage(1)
    fetchInvestigations()
  }

  const handleDelete = async (id: string, title: string) => {
    if (!window.confirm(`Are you sure you want to delete investigation "${title}"?`)) return
    try {
      await api.deleteInvestigation(id)
      fetchInvestigations()
    } catch (err) {
      alert('Failed to delete investigation')
    }
  }

  const handleRenameSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editInv || !newTitle.trim()) return
    try {
      await api.updateInvestigation(editInv.id, { title: newTitle.trim() })
      setEditInv(null)
      fetchInvestigations()
    } catch (err) {
      alert('Failed to update title')
    }
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Investigation History</h1>
          <p className="text-xs text-slate-400 mt-1">Persistent database of all past PCAP analyses & forensic sessions</p>
        </div>
        <Link
          to="/"
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-400 text-slate-950 font-semibold text-xs hover:bg-cyan-300 transition-all shadow-lg shadow-cyan-500/20"
        >
          + Upload New PCAP
        </Link>
      </div>

      {/* Controls: Search and Filters */}
      <div className="bg-slate-900/90 border border-slate-800 p-4 rounded-2xl flex flex-col md:flex-row gap-4 items-center justify-between backdrop-blur">
        <form onSubmit={handleSearchSubmit} className="relative w-full md:w-96">
          <Search className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by title, IP, domain, filename..."
            className="w-full pl-10 pr-4 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
          />
        </form>

        <div className="flex items-center gap-3 w-full md:w-auto">
          <div className="flex items-center gap-2 text-xs text-slate-400 font-semibold">
            <Filter className="h-3.5 w-3.5" /> Filter:
          </div>

          <select
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Risk Levels</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFORMATIONAL">Informational</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Statuses</option>
            <option value="completed">Completed</option>
            <option value="processing">Processing</option>
            <option value="failed">Failed</option>
          </select>
        </div>
      </div>

      {/* Investigations Table */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        {loading ? (
          <div className="p-12 text-center">
            <div className="animate-spin h-6 w-6 border-2 border-cyan-400 border-t-transparent rounded-full mx-auto" />
            <p className="text-xs text-slate-500 mt-2">Loading persistent history...</p>
          </div>
        ) : investigations.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <Shield className="h-10 w-10 text-slate-600 mx-auto" />
            <h3 className="text-sm font-bold text-slate-300">No investigations found</h3>
            <p className="text-xs text-slate-500 max-w-sm mx-auto">
              No previous PCAP analyses matched your filters. Upload your first capture file to start investigating.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-bold uppercase tracking-wider text-slate-400">
                  <th className="py-3.5 px-4">Investigation Title & File</th>
                  <th className="py-3.5 px-4">Risk Classification</th>
                  <th className="py-3.5 px-4">Status</th>
                  <th className="py-3.5 px-4">Packets / Size</th>
                  <th className="py-3.5 px-4">Date</th>
                  <th className="py-3.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {investigations.map((inv) => {
                  const isHigh = inv.risk_score >= 75
                  const isMed = inv.risk_score >= 40 && inv.risk_score < 75
                  return (
                    <tr key={inv.id} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-3.5 px-4">
                        <Link to={`/investigations/${inv.id}`} className="font-bold text-slate-100 hover:text-cyan-400 transition-colors block">
                          {inv.title}
                        </Link>
                        <p className="text-[11px] text-slate-500 font-mono mt-0.5">{inv.original_filename}</p>
                      </td>

                      <td className="py-3.5 px-4">
                        <span
                          className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[10px] font-bold uppercase ${
                            isHigh
                              ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                              : isMed
                              ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                              : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                          }`}
                        >
                          <Shield className="h-3 w-3" /> {inv.risk_classification} ({inv.risk_score.toFixed(0)})
                        </span>
                      </td>

                      <td className="py-3.5 px-4">
                        {inv.status === 'completed' && (
                          <span className="text-emerald-400 flex items-center gap-1 font-semibold text-[11px]">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Complete
                          </span>
                        )}
                        {inv.status === 'processing' && (
                          <span className="text-amber-400 flex items-center gap-1 font-semibold text-[11px] animate-pulse">
                            <Clock className="h-3.5 w-3.5" /> Analyzing...
                          </span>
                        )}
                        {inv.status === 'failed' && (
                          <span className="text-rose-400 flex items-center gap-1 font-semibold text-[11px]">
                            <AlertTriangle className="h-3.5 w-3.5" /> Failed
                          </span>
                        )}
                      </td>

                      <td className="py-3.5 px-4 text-slate-300 font-mono text-[11px]">
                        {inv.packet_count.toLocaleString()} pkts
                        <div className="text-[10px] text-slate-500">{(inv.file_size / (1024 * 1024)).toFixed(2)} MB</div>
                      </td>

                      <td className="py-3.5 px-4 text-slate-400 text-[11px]">
                        {inv.created_at ? new Date(inv.created_at).toLocaleDateString() : 'N/A'}
                        <div className="text-[10px] text-slate-500">{inv.owner_username}</div>
                      </td>

                      <td className="py-3.5 px-4 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <Link
                            to={`/investigations/${inv.id}`}
                            className="px-2.5 py-1 rounded-lg bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 hover:bg-cyan-500/30 transition-all text-[11px] font-semibold"
                          >
                            Open
                          </Link>
                          <button
                            type="button"
                            onClick={() => {
                              setEditInv(inv)
                              setNewTitle(inv.title)
                            }}
                            className="p-1.5 text-slate-400 hover:text-white transition-colors"
                            title="Rename Investigation"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDelete(inv.id, inv.title)}
                            className="p-1.5 text-slate-400 hover:text-rose-400 transition-colors"
                            title="Delete Investigation"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Footer */}
        {total > 15 && (
          <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>Showing {investigations.length} of {total} investigations</span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="p-1.5 rounded-lg border border-slate-800 disabled:opacity-30 hover:bg-slate-800"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
              <span>Page {page}</span>
              <button
                type="button"
                disabled={page * 15 >= total}
                onClick={() => setPage((p) => p + 1)}
                className="p-1.5 rounded-lg border border-slate-800 disabled:opacity-30 hover:bg-slate-800"
              >
                <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Edit Title Modal */}
      {editInv && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4">
            <h3 className="text-base font-bold text-white">Rename Investigation</h3>
            <form onSubmit={handleRenameSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">Investigation Name</label>
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setEditInv(null)}
                  className="px-4 py-2 rounded-xl text-xs text-slate-400 hover:text-white"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300"
                >
                  Save Changes
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
