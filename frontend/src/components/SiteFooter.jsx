import React from 'react';
import Logo from './Logo';
import { Link } from 'react-router-dom';

export default function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <div className="site-footer-about">
          <Link to="/" className="brand">
            <Logo />
            Falco
          </Link>
          <p className="small muted">Security review for your code, in seconds.</p>
        </div>

        <div className="site-footer-cols">
          <div>
            <p className="site-footer-title">Product</p>
            <Link to="/#features">Features</Link>
            <Link to="/#how">How it works</Link>
            <Link to="/demo">Demo</Link>
          </div>
          <div>
            <p className="site-footer-title">Account</p>
            <Link to="/login">Sign in</Link>
            <Link to="/register">Create account</Link>
          </div>
        </div>
      </div>

      <p className="site-footer-copy small faint">
        &copy; {new Date().getFullYear()} Falco. All rights reserved.
      </p>
    </footer>
  );
}
