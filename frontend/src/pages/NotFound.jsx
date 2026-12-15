import React from 'react';
import { Link } from 'react-router-dom';

export default function NotFound() {
  return (
    <div className="center-state" style={{ minHeight: '100vh' }}>
      <div className="glass not-found">
        <h1 className="display gradient-text">404</h1>
        <p className="muted">This page doesn't exist.</p>
        <div className="row" style={{ justifyContent: 'center', gap: 10 }}>
          <Link to="/" className="btn btn-primary">Go home</Link>
          <Link to="/dashboard" className="btn btn-ghost">Open app</Link>
        </div>
      </div>
    </div>
  );
}
