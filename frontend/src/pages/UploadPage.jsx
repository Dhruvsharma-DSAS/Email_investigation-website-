import { useState } from 'react'
import { useNavigate } from 'react-router-dom'

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || (
  import.meta.env.DEV ? 'http://localhost:8000' : ''
)

function UploadPage() {
  const [selectedFile, setSelectedFile] = useState(null)
  const [rawHeaders, setRawHeaders] = useState('')
  const [errorMessage, setErrorMessage] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)
  const navigate = useNavigate()

  function handleFileChange(event) {
    const files = event.target.files
    if (files.length === 0) {
      setSelectedFile(null)
    } else {
      setSelectedFile(files[0])
    }
  }

  function handleRawHeadersChange(event) {
    setRawHeaders(event.target.value)
  }

  async function submitReport(response) {
    if (!response.ok) {
      const errorBody = await response.json()
      setErrorMessage(errorBody.detail)
      setIsSubmitting(false)
      return
    }

    const report = await response.json()
    sessionStorage.setItem('reportData', JSON.stringify(report))
    navigate('/report')
  }

  async function handleFileSubmit(event) {
    event.preventDefault()

    if (selectedFile === null) {
      setErrorMessage('Choose a .eml file first')
      return
    }

    setErrorMessage('')
    setIsSubmitting(true)

    const formData = new FormData()
    formData.append('file', selectedFile)

    try {
      const response = await fetch(API_BASE_URL + '/analyze', {
        method: 'POST',
        body: formData,
      })
      await submitReport(response)
    } catch (error) {
      setErrorMessage('Could not reach the backend at ' + API_BASE_URL)
      setIsSubmitting(false)
    }
  }

  async function handleRawSubmit(event) {
    event.preventDefault()

    if (rawHeaders.trim() === '') {
      setErrorMessage('Paste some headers first')
      return
    }

    setErrorMessage('')
    setIsSubmitting(true)

    try {
      const response = await fetch(API_BASE_URL + '/analyze-raw', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ headers: rawHeaders }),
      })
      await submitReport(response)
    } catch (error) {
      setErrorMessage('Could not reach the backend at ' + API_BASE_URL)
      setIsSubmitting(false)
    }
  }

  let errorBox = null
  if (errorMessage !== '') {
    errorBox = <div className="error-box">{errorMessage}</div>
  }

  let submitButtonText = 'Analyze'
  if (isSubmitting) {
    submitButtonText = 'Analyzing...'
  }

  return (
    <div className="page upload-page">
      <h1>Email Forensic Analysis</h1>
      <p className="subtitle">Upload a .eml file or paste raw headers to analyze.</p>

      {errorBox}

      <form className="upload-block" onSubmit={handleFileSubmit}>
        <h2>Upload a .eml file</h2>
        <input type="file" accept=".eml" onChange={handleFileChange} />
        <button type="submit" disabled={isSubmitting}>{submitButtonText}</button>
      </form>

      <div className="divider">or</div>

      <form className="upload-block" onSubmit={handleRawSubmit}>
        <h2>Paste raw headers</h2>
        <p className="paste-hint">
          For full analysis, paste the complete email source, not just the
          visible text. In Gmail: open the message, click the three dots,
          choose <strong>Show original</strong>, then copy everything and
          paste it below. A plain pasted message still gets a limited
          analysis, but origin tracing and authentication checks need the
          full source.
        </p>
        <textarea
          rows="12"
          placeholder="Paste the full email source, including headers..."
          value={rawHeaders}
          onChange={handleRawHeadersChange}
        />
        <button type="submit" disabled={isSubmitting}>{submitButtonText}</button>
      </form>
    </div>
  )
}

export default UploadPage
