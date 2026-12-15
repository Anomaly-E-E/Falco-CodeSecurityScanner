import React from 'react';
import Logo from './Logo';
import { Link, Navigate } from 'react-router-dom';
import useAuth from '../hooks/useAuth';

// title/subtitle sit inside the card; redirectIfSignedIn is for login and register
export default function AuthLayout({ title, subtitle, children, footer, redirectIfSignedIn = false }) {
  const { user, loading } = useAuth();

  if (redirectIfSignedIn && !loading && user) {
    return <Navigate to="/dashboard" replace />;
  }

  return (
    <div className="auth-wrap">
      <div className="auth-inner fade-in">
        <div className="auth-brand">
          <Link to="/" className="brand">
            <Logo />
            Falco
          </Link>
        </div>

        <div className="glass auth-card">
          {title && <h1>{title}</h1>}
          {subtitle && <p className="small muted auth-sub">{subtitle}</p>}
          {children}
        </div>

        {footer && (
          <p className="muted small" style={{ textAlign: 'center', marginTop: 18 }}>{footer}</p>
        )}
        <div className="auth-links">
          <Link to="/" className="muted">Back to home</Link>
          <Link to="/demo">Try the demo</Link>
        </div>
      </div>
    </div>
  );
}
