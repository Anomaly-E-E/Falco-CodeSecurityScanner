import React from 'react';
import { useNavigate } from 'react-router-dom';
import useAuth from '../hooks/useAuth';

const STARTING_CREDITS = 10;

export default function Account() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const credits = user?.credits ?? 0;
  const percent = Math.min(100, Math.max(0, (credits / STARTING_CREDITS) * 100));

  function handleLogout() {
    logout();
    navigate('/login');
  }

  return (
    <div className="page" style={{ maxWidth: 900 }}>
      <div className="app-header reveal">
        <div>
          <h1 className="page-title">Account</h1>
          <p className="muted small">Your profile and scan usage.</p>
        </div>
      </div>

      <div className="account-grid">
        <section className="panel reveal" style={{ '--delay': '0.05s' }}>
          <h2 className="card-title">Profile</h2>
          <p className="card-sub">The email you sign in with.</p>
          <div className="kv">
            <span>Email</span>
            <span style={{ overflowWrap: 'anywhere', textAlign: 'right' }}>{user?.email}</span>
          </div>
          <div className="kv">
            <span>Status</span>
            <span className="status-dot" style={{ color: user?.isVerified === false ? 'var(--medium)' : 'var(--accent)' }}>
              {user?.isVerified === false ? 'Not verified' : 'Verified'}
            </span>
          </div>
        </section>

        <section className="panel reveal" style={{ '--delay': '0.1s' }}>
          <h2 className="card-title">Usage</h2>
          <p className="card-sub">Credits left for new scans.</p>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <span className="big-number">{credits}</span>
            <span className="small muted">of {STARTING_CREDITS} starting credits</span>
          </div>
          <div
            className="progress"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={STARTING_CREDITS}
            aria-valuenow={credits}
            aria-label="Credits remaining"
          >
            <div className="progress-bar" style={{ width: `${percent}%` }} />
          </div>
          <p className="small faint">1 credit = 1 scan. If a scan fails, the credit is refunded automatically.</p>
        </section>
      </div>

      <section className="panel reveal" style={{ marginTop: 18, '--delay': '0.15s' }}>
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div>
            <h2 className="card-title">Sign out</h2>
            <p className="small muted">You'll need your email and password to sign back in.</p>
          </div>
          <button type="button" className="btn btn-danger" onClick={handleLogout}>Sign out</button>
        </div>
      </section>
    </div>
  );
}
