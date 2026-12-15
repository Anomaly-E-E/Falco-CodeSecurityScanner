import React, { useState } from 'react';
import useAuth from '../hooks/useAuth';
import api from '../api/client';
import CodeEditor, { MAX_CODE_LENGTH } from '../components/CodeEditor';
import CodeView, { scrollToLine } from '../components/CodeView';
import ScanResults from '../components/ScanResults';
import LoadingSpinner from '../components/LoadingSpinner';

const LANGUAGES = ['Python', 'JavaScript', 'Java', 'C/C++'];

const EXAMPLE = `import sqlite3

def get_user(username):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()

ADMIN_PASSWORD = "admin123"
`;

function ScanningState() {
  return (
    <div className="fade-in">
      <div className="panel progress-text">
        <LoadingSpinner size={18} />
        <span className="small muted">Analyzing your code. This usually takes a few seconds.</span>
      </div>
      {[0, 1, 2].map(i => (
        <div key={i} className="panel skeleton-card" style={{ opacity: 1 - i * 0.25 }}>
          <div className="row">
            <div className="skeleton" style={{ width: 54, height: 22 }} />
            <div className="skeleton" style={{ width: '40%', height: 16 }} />
          </div>
          <div className="skeleton" style={{ width: '90%', height: 12 }} />
          <div className="skeleton" style={{ width: '70%', height: 12 }} />
        </div>
      ))}
    </div>
  );
}

function IdleState() {
  return (
    <div className="panel" style={{ padding: '32px 28px' }}>
      <p className="h3">Results will appear here</p>
      <p className="small muted" style={{ marginTop: 4 }}>Each finding comes with the line, a severity and a suggested fix.</p>
      <ol className="tips">
        <li><span className="tip-num">1</span>Paste a file or a single function. Smaller pieces give more focused results.</li>
        <li><span className="tip-num">2</span>Run the scan. It costs one credit, refunded if the scan fails.</li>
        <li><span className="tip-num">3</span>Click a line number on a finding to jump to it in your code.</li>
      </ol>
    </div>
  );
}

export default function Dashboard() {
  const { user, refreshCredits } = useAuth();
  const [code, setCode] = useState('');
  const [scannedCode, setScannedCode] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');

  const credits = user?.credits ?? null;
  const noCredits = credits !== null && credits <= 0;
  const empty = code.trim().length === 0;
  const tooLong = code.length > MAX_CODE_LENGTH;
  const canScan = !empty && !tooLong && !noCredits && !scanning;

  let hint = '';
  if (noCredits) hint = 'You have no scans left.';
  else if (tooLong) hint = `Code is over the ${MAX_CODE_LENGTH.toLocaleString()} character limit.`;
  else if (empty) hint = 'Paste some code to enable the scan.';

  async function handleScan() {
    setError('');
    setScanResult(null);
    setScanning(true);

    const { ok, data, error: err } = await api.post('/scans/analyze', { code });
    setScanning(false);

    if (!ok) {
      setError(err);
      // a failed scan may still have changed credits (e.g. refunded), so resync
      refreshCredits();
      return;
    }

    setScannedCode(code);
    setScanResult(data.scan);
    refreshCredits();
  }

  let results;
  if (scanning) results = <ScanningState />;
  else if (scanResult) {
    results = (
      <ScanResults
        vulnerabilities={scanResult.vulnerabilities || []}
        language={scanResult.language}
        onLineClick={scrollToLine}
      />
    );
  } else results = <IdleState />;

  return (
    <div className="page">
      <div className="app-header reveal">
        <div>
          <h1 className="page-title">New scan</h1>
          <p className="muted small">
            {credits === null ? 'Loading credits...' : `${credits} ${credits === 1 ? 'scan' : 'scans'} left`}
          </p>
        </div>
      </div>

      <div className="split">
        <div className="reveal" style={{ '--delay': '0.06s' }}>
          <div className="panel editor-card">
            <div className="editor-bar">
              <div className="row" style={{ gap: 6 }}>
                {LANGUAGES.map(lang => <span key={lang} className="chip">{lang}</span>)}
              </div>
              <div className="row" style={{ gap: 6 }}>
                <button type="button" className="btn btn-ghost btn-small" onClick={() => setCode(EXAMPLE)} disabled={scanning}>
                  Load example
                </button>
                <button type="button" className="btn btn-link" onClick={() => setCode('')} disabled={scanning || empty}>
                  Clear
                </button>
              </div>
            </div>
            <CodeEditor value={code} onChange={setCode} disabled={scanning} />
          </div>

          <button
            type="button"
            onClick={handleScan}
            disabled={!canScan}
            className="btn btn-primary btn-large btn-block"
            style={{ marginTop: 14 }}
          >
            {scanning ? <><LoadingSpinner size={16} color="var(--on-accent)" /> Scanning...</> : 'Scan code'}
          </button>
          {hint && !scanning && <p className="small faint scan-hint">{hint}</p>}

          {error && <div className="error-msg" role="alert" style={{ marginTop: 14 }}>{error}</div>}

          {scanResult && !scanning && (
            <div className="fade-in" style={{ marginTop: 28 }}>
              <h2 className="label">Scanned code</h2>
              <CodeView code={scannedCode} vulnerabilities={scanResult.vulnerabilities || []} />
            </div>
          )}
        </div>

        <div className="reveal" style={{ '--delay': '0.12s' }}>
          <h2 className="sr-only">Results</h2>
          {results}
        </div>
      </div>
    </div>
  );
}
