import { Routes, Route } from 'react-router-dom'
import UploadPage from './pages/UploadPage.jsx'
import ReportPage from './pages/ReportPage.jsx'

function App() {
  return (
    <Routes>
      <Route path="/" element={<UploadPage />} />
      <Route path="/report" element={<ReportPage />} />
    </Routes>
  )
}

export default App
