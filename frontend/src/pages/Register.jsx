import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import useAuth from '../hooks/useAuth';
import AuthLayout from '../components/AuthLayout';

// same rules as backend/src/utils/validation.js
const RULES = [
  { label: '8+ characters', test: p => p.length >= 8 },
  { label: 'Uppercase letter', test: p => /[A-Z]/.test(p) },
  { label: 'Lowercase letter', test: p => /[a-z]/.test(p) },
  { label: 'A number', test: p => /[0-9]/.test(p) },
];

export default function Register() {
  const { register } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [loading, setLoading] = useState(false);

  const passwordOk = RULES.every(rule => rule.test(password));

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    if (!passwordOk) {
      setError('Password does not meet the requirements below.');
      return;
    }
    if (password !== confirm) {
      setError('Passwords do not match');
      return;
    }

    setLoading(true);
    const result = await register(email, password);
    if (result.ok) {
      setDone(true);
    } else {
      setError(result.error);
      setLoading(false);
    }
  }

  if (done) {
    return (
      <AuthLayout
        title="Check your inbox"
        footer={<>Already verified? <Link to="/login">Sign in</Link></>}
      >
        <p className="small muted" style={{ marginTop: 6 }}>
          We sent a verification link to <strong style={{ color: 'var(--text)' }}>{email}</strong>.
          Open it to activate your account and get your 10 free scans.
        </p>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      redirectIfSignedIn
      title="Create your account"
      subtitle="10 free scans to start. No card needed."
      footer={<>Have an account? <Link to="/login">Sign in</Link></>}
    >
      {error && <div className="error-msg" role="alert">{error}</div>}
      <form onSubmit={handleSubmit}>
        <div className="form-group">
          <label className="label" htmlFor="email">Email</label>
          <input id="email" type="email" autoComplete="email" className="form-input" value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder="you@example.com" required autoFocus />
        </div>
        <div className="form-group">
          <label className="label" htmlFor="password">Password</label>
          <input id="password" type="password" autoComplete="new-password" className="form-input" value={password}
            onChange={e => setPassword(e.target.value)}
            aria-describedby="password-rules" required />
        </div>
        <ul className="checklist" id="password-rules" aria-label="Password requirements">
          {RULES.map(rule => (
            <li key={rule.label} className={rule.test(password) ? 'ok' : ''}>{rule.label}</li>
          ))}
        </ul>
        <div className="form-group">
          <label className="label" htmlFor="confirm">Confirm password</label>
          <input id="confirm" type="password" autoComplete="new-password"
            className={`form-input ${confirm && confirm !== password ? 'invalid' : ''}`}
            value={confirm}
            onChange={e => setConfirm(e.target.value)} required />
        </div>
        <button type="submit" className="btn btn-primary btn-block" disabled={loading} style={{ marginTop: 6 }}>
          {loading ? 'Creating account...' : 'Create account'}
        </button>
      </form>
    </AuthLayout>
  );
}
