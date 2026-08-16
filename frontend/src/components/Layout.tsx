import React from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { Shield, Upload, BarChart3, Clock, FileText, Globe, Moon, Sun, Settings as SettingsIcon, LogOut, User as UserIcon, Activity } from 'lucide-react'
import clsx from 'clsx'
import { useAuth } from '../context/AuthContext'
import { useTheme } from '../hooks/useTheme'

const NAV_ITEMS = [
  { path: '/dashboard', label: 'SOC Overview', icon: BarChart3 },
  { path: '/investigations', label: 'Investigations', icon: Clock },
  { path: '/upload', label: 'PCAP Upload', icon: Upload },
  { path: '/audit-logs', label: 'Audit Logs', icon: Activity },
  { path: '/settings', label: 'Settings', icon: SettingsIcon },
]

export function Layout({ children }: { children: React.ReactNode }) {
  const location = useLocation()
  const navigate = useNavigate()
  const { isDark, toggle } = useTheme()
  const { user, logout } = useAuth()

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  return (
    <div className="min-h-screen flex flex-col font-sans bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/80 bg-slate-900/90 backdrop-blur sticky top-0 z-50 shadow-lg">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            <Link to="/dashboard" className="flex items-center gap-3">
              <div className="h-9 w-9 rounded-lg bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center text-cyan-400 shadow-cyan-500/20 shadow-md">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-base font-bold text-white tracking-wide">SOC PCAP Platform</h1>
                <p className="text-[10px] text-cyan-400 uppercase font-mono tracking-wider">Production Forensic Engine</p>
              </div>
            </Link>

            <nav className="hidden md:flex items-center gap-1">
              {NAV_ITEMS.map(({ path, label, icon: Icon }) => {
                const active = location.pathname === path || (path !== '/dashboard' && location.pathname.startsWith(path))
                return (
                  <Link
                    key={path}
                    to={path}
                    className={clsx(
                      'flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs font-semibold transition-all',
                      active
                        ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                        : 'text-slate-400 hover:text-white hover:bg-slate-800/60',
                    )}
                  >
                    <Icon className="h-4 w-4" />
                    {label}
                  </Link>
                )
              })}

              <button
                type="button"
                onClick={toggle}
                className="ml-2 p-2 rounded-xl text-slate-400 hover:text-white hover:bg-slate-800/60 transition-colors"
                title="Toggle Theme"
              >
                {isDark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-400" />}
              </button>

              {user ? (
                <div className="ml-3 flex items-center gap-2 border-l border-slate-800 pl-3">
                  <div className="text-right">
                    <div className="text-xs font-bold text-slate-200">{user.username}</div>
                    <div className="text-[10px] text-cyan-400 uppercase font-mono">{user.role}</div>
                  </div>
                  <button
                    type="button"
                    onClick={handleLogout}
                    className="p-2 rounded-xl text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
                    title="Sign Out"
                  >
                    <LogOut className="h-4 w-4" />
                  </button>
                </div>
              ) : (
                <Link
                  to="/login"
                  className="ml-3 px-3.5 py-1.5 rounded-xl bg-cyan-400 text-slate-950 font-bold text-xs hover:bg-cyan-300 transition-all shadow-md shadow-cyan-500/20"
                >
                  Sign In
                </Link>
              )}
            </nav>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl mx-auto w-full px-4 sm:px-6 lg:px-8 py-6">{children}</main>

      <footer className="border-t border-slate-800/60 py-4 text-center text-xs text-slate-500">
        SOC PCAP Investigation Platform &bull; Professional Network Forensics & Behavioral Threat Hunting Suite
      </footer>
    </div>
  )
}
