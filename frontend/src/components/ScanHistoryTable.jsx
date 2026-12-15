import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../api/client';
import LoadingSpinner from './LoadingSpinner';
import EmptyState from './EmptyState';
import LanguageTag from './LanguageTag';
import { formatDate } from '../utils/formatDate';

const PAGE_SIZE = 10;

export default function ScanHistoryTable({ refreshKey }) {
  const navigate = useNavigate();
  const [scans, setScans] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // a new scan should show up at the top, so jump back to page 1
  useEffect(() => { setPage(1); }, [refreshKey]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');

    api.get(`/scans/history?page=${page}&limit=${PAGE_SIZE}`).then(({ ok, data, error: err }) => {
      if (cancelled) return;
      if (ok) {
        setScans(data.scans || []);
        setTotal(data.totalScans || 0);
      } else {
        setError(err || 'Could not load scan history');
      }
      setLoading(false);
    });

    return () => { cancelled = true; };
  }, [page, refreshKey]);

  const totalPages = Math.ceil(total / PAGE_SIZE);

  if (loading) {
    return <div className="center-state"><LoadingSpinner /></div>;
  }

  if (error) return <div className="error-msg">{error}</div>;

  if (scans.length === 0) {
    return <div className="panel"><EmptyState message="No scans yet." /></div>;
  }

  return (
    <div>
      <div className="panel" style={{ padding: 0, overflow: 'hidden' }}>
        {scans.map(scan => (
          <button key={scan.id} type="button" className="list-row" onClick={() => navigate(`/scans/${scan.id}`)}>
            <span className="row">
              <LanguageTag language={scan.language} />
              <span className="small muted">{formatDate(scan.scannedAt)}</span>
            </span>
            <span className="small" style={{ color: scan.vulnerabilitiesCount > 0 ? 'var(--high)' : 'var(--low)' }}>
              {scan.vulnerabilitiesCount > 0
                ? `${scan.vulnerabilitiesCount} issue${scan.vulnerabilitiesCount === 1 ? '' : 's'}`
                : 'No issues'}
            </span>
          </button>
        ))}
      </div>

      {totalPages > 1 && (
        <div className="row" style={{ justifyContent: 'space-between', marginTop: 12 }}>
          <button type="button" className="btn btn-ghost btn-small" onClick={() => setPage(p => p - 1)} disabled={page === 1}>
            Previous
          </button>
          <span className="small muted">Page {page} of {totalPages}</span>
          <button type="button" className="btn btn-ghost btn-small" onClick={() => setPage(p => p + 1)} disabled={page >= totalPages}>
            Next
          </button>
        </div>
      )}
    </div>
  );
}
