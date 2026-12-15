import React, { useState } from 'react';
import useAuth from '../hooks/useAuth';
import api from '../api/client';
import CodeEditor, { MAX_CODE_LENGTH } from '../components/CodeEditor';
import CodeView, { scrollToLine } from '../components/CodeView';
import ScanResults from '../components/ScanResults';
import ScanHistoryTable from '../components/ScanHistoryTable';
import LoadingSpinner from '../components/LoadingSpinner';
import EmptyState from '../components/EmptyState';

export default function Dashboard() {
  const { user, refreshCredits } = useAuth();
  const [code, setCode] = useState('');
  const [scannedCode, setScannedCode] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [historyKey, setHistoryKey] = useState(0);

  const noCredits = (user?.credits ?? 1) <= 0;
  const tooLong = code.length > MAX_CODE_LENGTH;
  const canScan = code.trim().length > 0 && !tooLong && !noCredits && !scanning;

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
    setHistoryKey(k => k + 1);
  }

  let results;
  if (scanning) {
    results = (
      <div className="panel center-state">
        <LoadingSpinner />
        <p className="small muted">Analyzing your code. This usually takes a few seconds.</p>
      </div>
    );
  } else if (scanResult) {
    results = (
      <ScanResults
        vulnerabilities={scanResult.vulnerabilities || []}
        language={scanResult.language}
        onLineClick={scrollToLine}
      />
    );
  } else {
    results = <div className="panel"><EmptyState message="Paste some code and run a scan to see results here." /></div>;
  }

  return (
    <div className="page">
      <div className="split" style={{ marginBottom: 40 }}>
        <div>
          <h2 className="label">Code</h2>
          <CodeEditor value={code} onChange={setCode} disabled={scanning} />

          <button type="button" onClick={handleScan} disabled={!canScan} className="btn btn-primary btn-block" style={{ marginTop: 12 }}>
            {scanning ? 'Scanning...' : 'Scan code'}
          </button>

          {noCredits && (
            <div className="error-msg" style={{ marginTop: 12 }}>You have no credits left.</div>
          )}
          {error && <div className="error-msg" style={{ marginTop: 12 }}>{error}</div>}

          {scanResult && !scanning && (
            <div style={{ marginTop: 24 }}>
              <h2 className="label">Scanned code</h2>
              <CodeView code={scannedCode} vulnerabilities={scanResult.vulnerabilities || []} />
            </div>
          )}
        </div>

        <div>
          <h2 className="label">Results</h2>
          {results}
        </div>
      </div>

      <h2 className="label">History</h2>
      <ScanHistoryTable refreshKey={historyKey} />
    </div>
  );
}
