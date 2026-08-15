import { Link, useLocation } from 'react-router-dom'
import { Shield, Upload, BarChart3, Bug, Clock, FileText, Globe } from 'lucide-react'
import clsx from 'clsx'

const NAV_ITEMS = [
  { path: '/', label: 'Upload', icon: Upload },
  { path: '/dashboard', label: 'Dashboard', icon: BarChart3, match: '/dashboard' },
  { path: '/ioc', label: 'IOCs', icon: Globe, match: '/ioc' },
  { path: '/timeline', label: 'Timeline', icon: Clock, match: '/timeline' },
  { path: '/reports', label: 'Reports', icon: FileText, match: '/reports' },
]

export function Layout({ children }: { children: React.ReactNode }) {
  const location = useLocation()

  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b border-soc-border bg-soc-card/80 backdrop-blur sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            <Link to="/" className="flex items-center gap-3">
              <Shield className="h-8 w-8 text-soc-accent" />
              <div>
                <h1 className="text-lg font-bold text-white">SOC PCAP Analyzer</h1>
                <p className="text-xs text-gray-500">Network Forensics Platform</p>
              </div>
            </Link>
            <nav className="hidden md:flex items-center gap-1">
              {NAV_ITEMS.map(({ path, label, icon: Icon, match }) => {
                const active = match ? location.pathname.startsWith(match) : location.pathname === path
                return (
                  <Link
                    key={path}
                    to={path}
                    className={clsx(
                      'flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors',
                      active
                        ? 'bg-soc-accent/20 text-soc-accent'
                        : 'text-gray-400 hover:text-white hover:bg-slate-700/50',
                    )}
                  >
                    <Icon className="h-4 w-4" />
                    {label}
                  </Link>
                )
              })}
            </nav>
          </div>
        </div>
      </header>
      <main className="flex-1 max-w-7xl mx-auto w-full px-4 sm:px-6 lg:px-8 py-8">
        {children}
      </main>
      <footer className="border-t border-soc-border py-4 text-center text-xs text-gray-600">
        SOC PCAP Analyzer v1.0 — Built for Security Operations
      </footer>
    </div>
  )
}
