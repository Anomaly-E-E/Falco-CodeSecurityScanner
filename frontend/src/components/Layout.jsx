import React, { Suspense } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import Logo from './Logo';
import useAuth from '../hooks/useAuth';
import useTopbar from '../hooks/useTopbar';
import CreditsBadge from './CreditsBadge';
import UserMenu from './UserMenu';
import PageLoader from './PageLoader';

const LINKS = [
  { to: '/dashboard', label: 'Scan' },
  { to: '/history', label: 'History' },
  { to: '/account', label: 'Account' },
];

const linkClass = ({ isActive }) => `nav-link ${isActive ? 'active' : ''}`;

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const { scrolled, menuOpen, setMenuOpen } = useTopbar(8);

  function handleLogout() {
    logout();
    navigate('/login');
  }

  return (
    <div style={{ minHeight: '100vh' }}>
      <div className="topbar-wrap">
        <header className={`topbar ${scrolled ? 'scrolled' : ''}`}>
          <Link to="/" className="brand">
            <Logo />
            Falco
          </Link>

          <nav className="nav-links" aria-label="Main">
            {LINKS.map(link => (
              <NavLink key={link.to} to={link.to} className={linkClass}>{link.label}</NavLink>
            ))}
          </nav>

          <div className="topbar-right">
            <span className="nav-desktop-only"><CreditsBadge credits={user?.credits ?? null} /></span>
            <span className="nav-desktop-only"><UserMenu email={user?.email} onLogout={handleLogout} /></span>
            <button
              type="button"
              className="menu-toggle"
              aria-expanded={menuOpen}
              aria-controls="app-mobile-menu"
              onClick={() => setMenuOpen(o => !o)}
            >
              {menuOpen ? 'Close' : 'Menu'}
            </button>
          </div>
        </header>

        {menuOpen && (
          <nav id="app-mobile-menu" className="mobile-menu glass" aria-label="Main">
            {LINKS.map(link => (
              <NavLink key={link.to} to={link.to} className={linkClass}>{link.label}</NavLink>
            ))}
            <div className="mobile-menu-footer">
              <CreditsBadge credits={user?.credits ?? null} />
              <button type="button" className="btn btn-ghost btn-small" onClick={handleLogout}>Sign out</button>
            </div>
          </nav>
        )}
      </div>

      <main className="app-main">
        <Suspense fallback={<PageLoader />}>
          <Outlet />
        </Suspense>
      </main>
    </div>
  );
}
