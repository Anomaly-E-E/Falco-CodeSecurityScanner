import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import api from '../api/client';
import LoadingSpinner from './LoadingSpinner';
import EmptyState from './EmptyState';
import LanguageTag from './LanguageTag';
import { formatDate } from '../utils/formatDate';

const PAGE_SIZE = 10;

function countClass(count) {
  if (!count) return 'none';
  return count >= 3 ? 'many' : 'some';
}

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
    return <div className="panel center-state"><LoadingSpinner /></div>;
  }

  if (error) return <div className="error-msg" role="alert">{error}</div>;

  if (scans.length === 0) {
    return (
      <div className="panel">
        <EmptyState title="No scans yet" message="Your scans will show up here so you can come back to the results later.">
          <Link to="/dashboard" className="btn btn-primary" style={{ marginTop: 6 }}>Run your first scan</Link>
        </EmptyState>
      </div>
    );
  }

  return (
    <div>
      <div className="panel history-table">
        {scans.map(scan => (
          <button key={scan.id} type="button" className="list-row" onClick={() => navigate(`/scans/${scan.id}`)}>
            <span className="history-meta">
              <LanguageTag language={scan.language} />
              <span className="small muted">{formatDate(scan.scannedAt)}</span>
            </span>
            <span className="history-right">
              <span className={`count-badge ${countClass(scan.vulnerabilitiesCount)}`}>
                {scan.vulnerabilitiesCount > 0
                  ? `${scan.vulnerabilitiesCount} issue${scan.vulnerabilitiesCount === 1 ? '' : 's'}`
                  : 'Clean'}
              </span>
              <svg className="chev" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                <polyline points="9 6 15 12 9 18" />
              </svg>
            </span>
          </button>
        ))}
      </div>

      {totalPages > 1 && (
        <div className="pager">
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
