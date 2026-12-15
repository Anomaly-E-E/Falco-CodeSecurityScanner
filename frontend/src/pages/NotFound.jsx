import React from 'react';
import { Link } from 'react-router-dom';

export default function NotFound() {
  return (
    <div className="center-state" style={{ minHeight: '100vh' }}>
      <h1 style={{ fontSize: '2.5rem', fontWeight: 600 }}>404</h1>
      <p className="muted">Page not found.</p>
      <Link to="/dashboard" className="small">Go to dashboard</Link>
    </div>
  );
}
