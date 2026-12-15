import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import api from '../api/client';
import ScanResults from '../components/ScanResults';
import LoadingSpinner from '../components/LoadingSpinner';
import LanguageTag from '../components/LanguageTag';
import { formatDate } from '../utils/formatDate';

export default function ScanDetail() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    setScan(null);

    api.get(`/scans/${id}`).then(({ ok, data, error: err }) => {
      if (cancelled) return;
      if (ok) setScan(data);
      else setError(err);
      setLoading(false);
    });

    return () => { cancelled = true; };
  }, [id]);

  const count = scan?.vulnerabilitiesCount ?? scan?.vulnerabilities?.length ?? 0;

  return (
    <div className="page" style={{ maxWidth: 900 }}>
      <Link to="/history" className="small muted">Back to history</Link>

      {loading && (
        <div className="panel center-state" style={{ marginTop: 20 }}><LoadingSpinner /></div>
      )}

      {!loading && (error || !scan) && (
        <div className="error-msg" role="alert" style={{ marginTop: 20 }}>{error || 'Scan not found'}</div>
      )}

      {!loading && scan && (
        <div className="fade-in">
          <h1 className="page-title" style={{ marginTop: 16 }}>Scan report</h1>
          <div className="panel summary-bar reveal">
            <div className="summary-item">
              <span>Language</span>
              <span><LanguageTag language={scan.language} /></span>
            </div>
            <div className="summary-item">
              <span>Scanned</span>
              <span className="small">{formatDate(scan.scannedAt)}</span>
            </div>
            <div className="summary-item">
              <span>Size</span>
              <span className="small">{(scan.codeLength ?? 0).toLocaleString()} characters</span>
            </div>
            <div className="summary-item">
              <span>Findings</span>
              <span className="small">{count}</span>
            </div>
          </div>
          <ScanResults vulnerabilities={scan.vulnerabilities || []} language={scan.language} />
        </div>
      )}
    </div>
  );
}
