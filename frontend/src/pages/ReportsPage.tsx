import { useParams, Link } from 'react-router-dom'
import { Download, FileText, FileJson } from 'lucide-react'
import { api } from '../api/client'

export default function ReportsPage() {
  const { id } = useParams<{ id: string }>()

  if (!id) {
    return (
      <div className="text-center py-16">
        <FileText className="h-16 w-16 text-gray-600 mx-auto mb-4" />
        <h2 className="text-xl font-bold text-white mb-2">No Analysis Selected</h2>
        <p className="text-gray-500 mb-4">Upload a PCAP file to generate reports</p>
        <Link to="/" className="btn-primary">Upload PCAP</Link>
      </div>
    )
  }

  const reports = [
    {
      title: 'PDF Report',
      desc: 'Executive and technical findings in PDF format',
      icon: FileText,
      url: api.pdfUrl(id),
      format: 'PDF',
    },
    {
      title: 'JSON Report',
      desc: 'Complete analysis data in JSON format',
      icon: FileJson,
      url: `${api.pdfUrl(id).replace('/pdf', '')}`,
      format: 'JSON',
    },
    {
      title: 'IOC Export',
      desc: 'Indicators of compromise in CSV format',
      icon: Download,
      url: api.csvUrl(id),
      format: 'CSV',
    },
  ]

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Reports & Exports</h2>
        <p className="text-sm text-gray-500">Download analysis reports for analysis ID: {id}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {reports.map((report) => (
          <div key={report.title} className="card flex flex-col">
            <report.icon className="h-10 w-10 text-soc-accent mb-4" />
            <h3 className="text-lg font-semibold text-white">{report.title}</h3>
            <p className="text-sm text-gray-500 mt-1 flex-1">{report.desc}</p>
            <a
              href={report.url}
              download
              className="btn-primary mt-4 flex items-center justify-center gap-2"
            >
              <Download className="h-4 w-4" />
              Download {report.format}
            </a>
          </div>
        ))}
      </div>

      <div className="card">
        <h3 className="text-lg font-semibold text-white mb-2">Report Contents</h3>
        <ul className="text-sm text-gray-400 space-y-1 list-disc list-inside">
          <li>Executive summary in plain English</li>
          <li>Risk score and classification</li>
          <li>Network overview statistics</li>
          <li>DNS, HTTP, TLS, FTP, SMTP findings</li>
          <li>Malware hunting results with confidence levels</li>
          <li>Extracted IOCs (IPs, domains, URLs, hashes)</li>
          <li>Chronological event timeline</li>
        </ul>
      </div>
    </div>
  )
}
