import React from 'react';
import { Link, Outlet, useNavigate } from 'react-router-dom';
import useAuth from '../hooks/useAuth';
import CreditsBadge from './CreditsBadge';

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  function handleLogout() {
    logout();
    navigate('/login');
  }

  return (
    <div style={{ minHeight: '100vh' }}>
      <nav className="nav">
        <Link to="/dashboard" className="nav-brand">Falco</Link>

        <div className="row" style={{ gap: 16, flexWrap: 'nowrap' }}>
          <CreditsBadge credits={user?.credits ?? null} />
          <span className="muted small nav-email">{user?.email}</span>
          <button type="button" className="btn-link" onClick={handleLogout}>Sign out</button>
        </div>
      </nav>

      <main>
        <Outlet />
      </main>
    </div>
  );
}
