import React from 'react';
import { Link } from 'react-router-dom';
import ScanHistoryTable from '../components/ScanHistoryTable';

export default function History() {

  return (
    <div className="page" style={{ maxWidth: 900 }}>
      <div className="app-header reveal">
        <div>
          <h1 className="page-title">Scan history</h1>
          <p className="muted small">Every scan you've run, newest first.</p>
        </div>
        <Link to="/dashboard" className="btn btn-primary">New scan</Link>
      </div>

      <div className="reveal" style={{ '--delay': '0.08s' }}>
        <ScanHistoryTable />
      </div>
    </div>
  );
}
