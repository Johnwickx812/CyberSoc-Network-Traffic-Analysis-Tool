import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider } from './context/AuthContext'
import { Layout } from './components/Layout'
import DashboardPage from './pages/DashboardPage'
import InvestigationsPage from './pages/InvestigationsPage'
import AnalysisDetailsPage from './pages/AnalysisDetailsPage'
import UploadPage from './pages/UploadPage'
import AuditLogsPage from './pages/AuditLogsPage'
import LoginPage from './pages/LoginPage'
import RegisterPage from './pages/RegisterPage'
import SettingsPage from './pages/SettingsPage'

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Layout>
          <Routes>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/investigations" element={<InvestigationsPage />} />
            <Route path="/investigations/:id" element={<AnalysisDetailsPage />} />
            <Route path="/upload" element={<UploadPage />} />
            <Route path="/audit-logs" element={<AuditLogsPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/settings" element={<SettingsPage />} />

            {/* Backwards compatibility redirects */}
            <Route path="/dashboard/:id" element={<Navigate to="/investigations/:id" replace />} />
            <Route path="/details/:id" element={<Navigate to="/investigations/:id" replace />} />
            <Route path="/timeline/:id" element={<Navigate to="/investigations/:id" replace />} />
            <Route path="/intel/:id" element={<Navigate to="/investigations/:id" replace />} />
            <Route path="/ioc/:id" element={<Navigate to="/investigations/:id" replace />} />
            <Route path="/reports/:id" element={<Navigate to="/investigations/:id" replace />} />

            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </Layout>
      </BrowserRouter>
    </AuthProvider>
  )
}
