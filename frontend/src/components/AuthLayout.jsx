import React from 'react';
import { Link } from 'react-router-dom';

export default function AuthLayout({ children, footer }) {
  return (
    <div style={{
      minHeight: '100vh',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: 24,
    }}>
      <div style={{ width: '100%', maxWidth: 380 }}>
        <div style={{ textAlign: 'center', marginBottom: 24 }}>
          <h1 className="page-title">Falco</h1>
          <p className="muted small">Code security scanner</p>
        </div>
        <div className="panel" style={{ padding: '28px 24px' }}>
          {children}
        </div>
        {footer && (
          <p className="muted small" style={{ textAlign: 'center', marginTop: 18 }}>
            {footer}
          </p>
        )}
        <p className="small" style={{ textAlign: 'center', marginTop: 10 }}>
          <Link to="/demo">Try the demo</Link>
        </p>
      </div>
    </div>
  );
}
