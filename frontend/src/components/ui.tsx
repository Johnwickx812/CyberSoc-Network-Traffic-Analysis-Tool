import clsx from 'clsx'

const COLORS: Record<string, string> = {
  Critical: 'bg-red-600 text-white',
  High: 'bg-orange-500 text-white',
  Medium: 'bg-yellow-500 text-black',
  Low: 'bg-blue-500 text-white',
  Informational: 'bg-gray-500 text-white',
  'High Confidence': 'bg-orange-500 text-white',
  'Medium Confidence': 'bg-yellow-500 text-black',
  'Low Confidence': 'bg-blue-500 text-white',
}

interface RiskBadgeProps {
  classification: string
  score?: number
  size?: 'sm' | 'lg'
}

export function RiskBadge({ classification, score, size = 'sm' }: RiskBadgeProps) {
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 rounded-full font-semibold',
        COLORS[classification] || COLORS.Informational,
        size === 'lg' ? 'px-4 py-2 text-lg' : 'px-3 py-1 text-sm',
      )}
    >
      {classification}
      {score !== undefined && <span className="opacity-80">({Math.round(score)})</span>}
    </span>
  )
}

interface StatCardProps {
  title: string
  value: string | number
  subtitle?: string
  icon?: React.ReactNode
}

export function StatCard({ title, value, subtitle, icon }: StatCardProps) {
  return (
    <div className="card flex flex-col gap-1">
      <div className="flex items-center justify-between">
        <span className="text-sm text-gray-400">{title}</span>
        {icon && <span className="text-gray-500">{icon}</span>}
      </div>
      <span className="text-2xl font-bold text-white">{value}</span>
      {subtitle && <span className="text-xs text-gray-500">{subtitle}</span>}
    </div>
  )
}

interface LoadingSpinnerProps {
  message?: string
}

export function LoadingSpinner({ message = 'Loading...' }: LoadingSpinnerProps) {
  return (
    <div className="flex flex-col items-center justify-center gap-4 py-16">
      <div className="h-10 w-10 animate-spin rounded-full border-4 border-soc-accent border-t-transparent" />
      <p className="text-gray-400">{message}</p>
    </div>
  )
}
