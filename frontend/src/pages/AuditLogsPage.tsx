import React, { useEffect, useState } from 'react'
import { Shield, Clock, User, Activity } from 'lucide-react'
import { api } from '../api/client'

export default function AuditLogsPage() {
  const [logs, setLogs] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api
      .getAuditLogs()
      .then((res) => {
        setLogs(res.items)
        setTotal(res.total)
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false))
  }, [])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">System Audit Log</h1>
          <p className="text-xs text-slate-400 mt-1">Immutable security log of all analyst actions and PCAP investigations</p>
        </div>
      </div>

      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        {loading ? (
          <div className="p-12 text-center text-xs text-slate-500">Loading audit trail...</div>
        ) : logs.length === 0 ? (
          <div className="p-12 text-center text-xs text-slate-500">No audit logs recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 font-bold uppercase tracking-wider text-slate-400 text-[11px]">
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">User</th>
                  <th className="py-3 px-4">Action</th>
                  <th className="py-3 px-4">Resource</th>
                  <th className="py-3 px-4">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                {logs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/40">
                    <td className="py-3 px-4 text-cyan-400">{new Date(log.timestamp).toLocaleString()}</td>
                    <td className="py-3 px-4 text-slate-200 font-bold">{log.username}</td>
                    <td className="py-3 px-4 text-amber-400 uppercase font-bold">{log.action}</td>
                    <td className="py-3 px-4 text-slate-400">{log.resource_type ? `${log.resource_type}:${log.resource_id?.slice(0, 8)}` : 'N/A'}</td>
                    <td className="py-3 px-4 text-slate-300">{log.details ? JSON.stringify(log.details) : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
