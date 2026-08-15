import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Layout } from './components/Layout'
import UploadPage from './pages/UploadPage'
import DashboardPage from './pages/DashboardPage'
import IOCPage from './pages/IOCPage'
import TimelinePage from './pages/TimelinePage'
import ReportsPage from './pages/ReportsPage'

export default function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<UploadPage />} />
          <Route path="/dashboard/:id" element={<DashboardPage />} />
          <Route path="/dashboard" element={<Navigate to="/" replace />} />
          <Route path="/ioc/:id" element={<IOCPage />} />
          <Route path="/ioc" element={<Navigate to="/" replace />} />
          <Route path="/timeline/:id" element={<TimelinePage />} />
          <Route path="/timeline" element={<Navigate to="/" replace />} />
          <Route path="/reports/:id" element={<ReportsPage />} />
          <Route path="/reports" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  )
}
