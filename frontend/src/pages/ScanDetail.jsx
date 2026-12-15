import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import api from '../api/client';
import ScanResults from '../components/ScanResults';
import LoadingSpinner from '../components/LoadingSpinner';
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

  return (
    <div className="page" style={{ maxWidth: 860 }}>
      <Link to="/dashboard" className="small">Back to dashboard</Link>

      {loading && (
        <div className="center-state"><LoadingSpinner /></div>
      )}

      {!loading && (error || !scan) && (
        <div className="error-msg" style={{ marginTop: 20 }}>{error || 'Scan not found'}</div>
      )}

      {!loading && scan && (
        <>
          <p className="small muted" style={{ margin: '20px 0 12px' }}>
            Scanned {formatDate(scan.scannedAt)}, {(scan.codeLength ?? 0).toLocaleString()} characters
          </p>
          <ScanResults vulnerabilities={scan.vulnerabilities || []} language={scan.language} />
        </>
      )}
    </div>
  );
}
