import { useParams, Link } from 'react-router-dom'
import { Download, FileText, FileJson, CheckCircle2 } from 'lucide-react'
import { api, downloadReportFile } from '../api/client'

export default function ReportsPage() {
  const { id } = useParams<{ id: string }>()

  if (!id) {
    return (
      <div className="text-center py-16">
        <FileText className="h-16 w-16 text-slate-600 mx-auto mb-4" />
        <h2 className="text-xl font-bold text-white mb-2">No Analysis Selected</h2>
        <p className="text-slate-500 mb-4">Upload a PCAP file to generate reports</p>
        <Link to="/" className="btn-primary">Upload PCAP</Link>
      </div>
    )
  }

  const handleDownload = (url: string, defaultName: string) => {
    downloadReportFile(url, defaultName).catch((err) => {
      alert(`Download failed: ${err.message}`)
    })
  }

  const reports = [
    {
      title: 'SOC PDF Forensic Report',
      desc: 'Complete analyst report formatted for executive and technical review',
      icon: FileText,
      url: api.pdfUrl(id),
      filename: `report_${id}.pdf`,
      format: 'PDF',
    },
    {
      title: 'Structured JSON Data',
      desc: 'Raw structured analysis dictionary for SIEM ingestion and automated parsing',
      icon: FileJson,
      url: api.jsonUrl(id),
      filename: `report_${id}.json`,
      format: 'JSON',
    },
    {
      title: 'IOC Table CSV',
      desc: 'Exportable Indicators of Compromise for firewall, EDR, and IDS blocking rules',
      icon: Download,
      url: api.csvUrl(id),
      filename: `report_${id}.zip`,
      format: 'CSV (.zip)',
    },
  ]

  const reportSections = [
    '1. Executive Summary',
    '2. Technical Findings',
    '3. IOC Table',
    '4. MITRE ATT&CK Mapping',
    '5. Timeline',
    '6. Risk Assessment',
    '7. Threat Intelligence Results',
    '8. Recommendations',
    '9. Evidence Section',
  ]

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      <div className="bg-slate-900/60 p-5 rounded-xl border border-slate-800 backdrop-blur-md">
        <h2 className="text-xl font-bold text-white">SOC Forensic Reports & Multi-Format Exports</h2>
        <p className="text-xs text-slate-400 font-mono">Generated Artifacts for Analysis ID: {id}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {reports.map((report) => (
          <div key={report.title} className="card flex flex-col justify-between hover:border-slate-700 transition-all">
            <div>
              <div className="h-10 w-10 rounded-lg bg-cyan-500/10 text-cyan-400 flex items-center justify-center mb-3 border border-cyan-500/20">
                <report.icon className="h-5 w-5" />
              </div>
              <h3 className="text-base font-bold text-white">{report.title}</h3>
              <p className="text-xs text-slate-400 mt-1">{report.desc}</p>
            </div>
            <button
              onClick={() => handleDownload(report.url, report.filename)}
              className="btn-primary mt-5 text-xs flex items-center justify-center gap-2"
            >
              <Download className="h-4 w-4" />
              Export {report.format}
            </button>
          </div>
        ))}
      </div>

      <div className="card">
        <h3 className="text-sm font-bold text-white mb-3">Included Report Sections & Structure</h3>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {reportSections.map((sec, i) => (
            <div key={i} className="flex items-center gap-2 text-xs font-mono text-slate-300 bg-slate-950 p-2.5 rounded border border-slate-800">
              <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
              <span>{sec}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

