import React from 'react';
import { Link, NavLink } from 'react-router-dom';
import Logo from './Logo';
import useAuth from '../hooks/useAuth';
import useTopbar from '../hooks/useTopbar';

const LINKS = [
  { to: '/#features', label: 'Features' },
  { to: '/#how', label: 'How it works' },
  { to: '/#faq', label: 'FAQ' },
  { to: '/demo', label: 'Demo' },
];

function navClass({ isActive }) {
  return `nav-link${isActive ? ' active' : ''}`;
}

function HeaderLink({ link }) {
  // hash links point at sections on the landing page, so they shouldn't show as "active"
  if (link.to.includes('#')) {
    return <Link to={link.to} className="nav-link">{link.label}</Link>;
  }
  return <NavLink to={link.to} className={navClass}>{link.label}</NavLink>;
}

export default function SiteHeader() {
  const { user } = useAuth();
  const { scrolled, menuOpen, setMenuOpen } = useTopbar(24);

  const authButtons = user ? (
    <Link to="/dashboard" className="btn btn-primary btn-small">Open app</Link>
  ) : (
    <>
      <Link to="/login" className="btn btn-ghost btn-small">Sign in</Link>
      <Link to="/register" className="btn btn-primary btn-small">Get started</Link>
    </>
  );

  return (
    <header className="topbar-wrap">
      <div className={`topbar${scrolled ? ' scrolled' : ''}`}>
        <Link to="/" className="brand">
          <Logo />
          Falco
        </Link>

        <nav className="nav-links" aria-label="Main">
          {LINKS.map(link => <HeaderLink key={link.to} link={link} />)}
        </nav>

        <div className="row" style={{ gap: 8, flexWrap: 'nowrap' }}>
          <div className="row nav-desktop-only" style={{ gap: 8, flexWrap: 'nowrap' }}>
            {authButtons}
          </div>
          <button
            type="button"
            className="menu-toggle"
            aria-expanded={menuOpen}
            aria-controls="site-mobile-menu"
            onClick={() => setMenuOpen(open => !open)}
          >
            {menuOpen ? 'Close' : 'Menu'}
          </button>
        </div>
      </div>

      {menuOpen && (
        <nav id="site-mobile-menu" className="mobile-menu glass" aria-label="Mobile">
          {LINKS.map(link => <HeaderLink key={link.to} link={link} />)}
          <div className="row site-mobile-auth">{authButtons}</div>
        </nav>
      )}
    </header>
  );
}
