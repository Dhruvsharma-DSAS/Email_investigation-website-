import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'

function getRiskClass(score) {
  if (score >= 60) {
    return 'risk-high'
  }
  if (score >= 30) {
    return 'risk-suspicious'
  }
  return 'risk-low'
}

function LimitedAnalysisBanner({ completeness, limitations }) {
  if (completeness === 'full') {
    return null
  }

  return (
    <div className="limited-analysis-banner">
      <div className="limited-analysis-heading">
        Limited analysis — raw headers not provided
      </div>
      <p>
        Origin tracing, geolocation and authentication checks are
        unavailable. In Gmail: open the message, click the three dots,
        choose <strong>Show original</strong>, then copy everything and
        paste it here.
      </p>
      <ul>
        {limitations.map(function (limitation, index) {
          return <li key={index}>{limitation}</li>
        })}
      </ul>
    </div>
  )
}

function formatIntentLabel(label) {
  if (label === 'payment_diversion') {
    return 'Payment diversion'
  }
  if (label === 'fake_invoice') {
    return 'Fake invoice'
  }
  if (label === 'credential_harvest') {
    return 'Credential harvesting'
  }
  if (label === 'gift_card_scam') {
    return 'Gift card scam'
  }
  if (label === 'executive_impersonation') {
    return 'Executive impersonation'
  }
  return 'Benign'
}

function AiSummaryPanel({ aiSummary, aiIntent, aiAvailable }) {
  if (aiSummary === undefined || aiSummary === null) {
    return null
  }

  let sourceNote = 'Written by AI (Gemini) from the findings above.'
  if (aiAvailable === false) {
    sourceNote = 'AI is not configured — this is an automated restatement of the findings above, not a model-written summary.'
  }

  let intentLine = null
  if (aiIntent !== null && aiIntent !== undefined) {
    const intentLabel = formatIntentLabel(aiIntent.label)
    const confidencePercent = Math.round(aiIntent.confidence * 100)
    intentLine = (
      <p className="ai-intent-line">
        Likely intent: <strong>{intentLabel}</strong> ({confidencePercent}% confidence) — {aiIntent.reason}
      </p>
    )
  }

  return (
    <section className="panel ai-summary-panel">
      <h2>AI Summary <span className="ai-advisory-tag">advisory only, not the verdict</span></h2>
      <p className="ai-summary-text">{aiSummary}</p>
      {intentLine}
      <p className="ai-source-note">{sourceNote}</p>
    </section>
  )
}

function VerdictBanner({ score, verdict }) {
  const riskClass = getRiskClass(score)

  return (
    <div className={'verdict-banner ' + riskClass}>
      <div className="verdict-score">{score} / 100</div>
      <div className="verdict-text">{verdict}</div>
    </div>
  )
}

function FindingsList({ problems }) {
  if (problems.length === 0) {
    return (
      <section className="panel findings-panel">
        <h2>Findings</h2>
        <p>No problems found.</p>
      </section>
    )
  }

  return (
    <section className="panel findings-panel">
      <h2>Findings</h2>
      <ul className="findings-list">
        {problems.map(function (problem, index) {
          return <li key={index}>{problem}</li>
        })}
      </ul>
    </section>
  )
}

function RelayPath({ hops }) {
  return (
    <section className="panel relay-path-panel">
      <h2>Relay Path (oldest hop first)</h2>
      <table className="relay-table">
        <thead>
          <tr>
            <th>#</th>
            <th>Hostname</th>
            <th>IP</th>
            <th>Timestamp</th>
          </tr>
        </thead>
        <tbody>
          {hops.map(function (hop) {
            let hostnameText = hop.from_host
            if (hostnameText === '') {
              hostnameText = '(unknown)'
            }

            let ipText = 'no public IP'
            if (hop.public_ips.length > 0) {
              ipText = hop.public_ips.join(', ')
            }

            let timestampText = 'no timestamp'
            if (hop.timestamp !== null) {
              timestampText = hop.timestamp
            }

            return (
              <tr key={hop.position}>
                <td>{hop.position}</td>
                <td>{hostnameText}</td>
                <td>{ipText}</td>
                <td>{timestampText}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </section>
  )
}

function getConfidenceLabel(confidence) {
  if (confidence < 0.3) {
    return 'LOW'
  }
  if (confidence < 0.6) {
    return 'MEDIUM'
  }
  return 'HIGH'
}

function OriginPanel({ origin }) {
  if (origin === null) {
    return (
      <section className="panel origin-panel">
        <h2>Origin</h2>
        <p>No public originating IP could be extracted from this email.</p>
      </section>
    )
  }

  if (origin.geo_error !== null) {
    return (
      <section className="panel origin-panel">
        <h2>Origin</h2>
        <p className="origin-ip">IP address: {origin.ip}</p>
        <p className="geo-error">{origin.geo_error}</p>
      </section>
    )
  }

  const confidenceLabel = getConfidenceLabel(origin.attribution_confidence)
  const confidencePercent = Math.round(origin.attribution_confidence * 100)

  let cityText = origin.city
  if (cityText === null) {
    cityText = 'Unknown city'
  }

  let countryText = origin.country
  if (countryText === null) {
    countryText = 'Unknown country'
  }

  let ispText = origin.isp
  if (ispText === null) {
    ispText = 'Unknown ISP'
  }

  return (
    <section className="panel origin-panel">
      <h2>Origin</h2>
      <p className="origin-ip">IP address: {origin.ip}</p>
      <p className="origin-location-line">
        {cityText}, {countryText} — {ispText} — infrastructure: <strong>{origin.infrastructure_type}</strong>, attribution confidence: <strong>{confidenceLabel}</strong> ({confidencePercent}%)
      </p>
      <div className="confidence-box">
        <div className="confidence-box-heading">
          Attribution confidence: {confidenceLabel} ({confidencePercent}%)
        </div>
        <div className="confidence-box-explanation">{origin.attribution_explanation}</div>
      </div>
    </section>
  )
}

function getAuthStatusClass(value) {
  if (value === 'pass') {
    return 'auth-pass'
  }
  if (value === 'fail' || value === 'softfail') {
    return 'auth-fail'
  }
  return 'auth-neutral'
}

function AuthenticationPanel({ authentication }) {
  return (
    <section className="panel authentication-panel">
      <h2>Authentication</h2>
      <ul className="auth-list">
        <li className={getAuthStatusClass(authentication.spf)}>SPF: {authentication.spf}</li>
        <li className={getAuthStatusClass(authentication.dkim)}>DKIM: {authentication.dkim}</li>
        <li className={getAuthStatusClass(authentication.dmarc)}>DMARC: {authentication.dmarc}</li>
      </ul>
    </section>
  )
}

function ReportPage() {
  const [report, setReport] = useState(null)
  const [loadError, setLoadError] = useState('')
  const navigate = useNavigate()

  useEffect(function () {
    const stored = sessionStorage.getItem('reportData')
    if (stored === null) {
      setLoadError('No report found. Upload an email first.')
    } else {
      setReport(JSON.parse(stored))
    }
  }, [])

  function handleBackClick() {
    navigate('/')
  }

  if (loadError !== '') {
    return (
      <div className="page report-page">
        <p className="error-box">{loadError}</p>
        <button onClick={handleBackClick}>Back to upload</button>
      </div>
    )
  }

  if (report === null) {
    return (
      <div className="page report-page">
        <p>Loading...</p>
      </div>
    )
  }

  let relayPathSection = null
  if (report.hops.length > 0) {
    relayPathSection = <RelayPath hops={report.hops} />
  }

  let authenticationSection = null
  if (report.authentication.spf !== 'not available') {
    authenticationSection = <AuthenticationPanel authentication={report.authentication} />
  }

  return (
    <div className="page report-page">
      <LimitedAnalysisBanner completeness={report.analysis_completeness} limitations={report.limitations} />
      <VerdictBanner score={report.score} verdict={report.verdict} />
      <AiSummaryPanel aiSummary={report.ai_summary} aiIntent={report.ai_intent} aiAvailable={report.ai_available} />
      <FindingsList problems={report.problems} />
      {relayPathSection}
      <OriginPanel origin={report.origin} />
      {authenticationSection}
      <button className="back-button" onClick={handleBackClick}>Analyze another email</button>
    </div>
  )
}

export default ReportPage
