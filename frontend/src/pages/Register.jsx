import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import useAuth from '../hooks/useAuth';
import AuthLayout from '../components/AuthLayout';

// same rules as backend/src/utils/validation.js
function checkPassword(password) {
  if (password.length < 8) return 'Password must be at least 8 characters long';
  if (!/[A-Z]/.test(password)) return 'Password must contain at least one uppercase letter';
  if (!/[a-z]/.test(password)) return 'Password must contain at least one lowercase letter';
  if (!/[0-9]/.test(password)) return 'Password must contain at least one number';
  return '';
}

export default function Register() {
  const { register } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    if (password !== confirm) {
      setError('Passwords do not match');
      return;
    }
    const passwordError = checkPassword(password);
    if (passwordError) {
      setError(passwordError);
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
      <AuthLayout footer={<>Already verified? <Link to="/login">Sign in</Link></>}>
        <p className="small muted">
          We sent a verification link to <strong style={{ color: 'var(--text)' }}>{email}</strong>.
          Open it to activate your account.
        </p>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout footer={<>Have an account? <Link to="/login">Sign in</Link></>}>
      <p className="muted small" style={{ marginBottom: 16 }}>New accounts get 10 free scans.</p>
      {error && <div className="error-msg">{error}</div>}
      <form onSubmit={handleSubmit}>
        <div className="form-group">
          <label className="label" htmlFor="email">Email</label>
          <input id="email" type="email" autoComplete="email"className="form-input" value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder="you@example.com" required autoFocus />
        </div>
        <div className="form-group">
          <label className="label" htmlFor="password">Password</label>
          <input id="password" type="password" autoComplete="new-password"className="form-input" value={password}
            onChange={e => setPassword(e.target.value)}
            placeholder="8+ characters, upper, lower and a number" required />
        </div>
        <div className="form-group">
          <label className="label" htmlFor="confirm">Confirm password</label>
          <input id="confirm" type="password" autoComplete="new-password"className="form-input" value={confirm}
            onChange={e => setConfirm(e.target.value)} required />
        </div>
        <button type="submit" className="btn btn-primary btn-block" disabled={loading} style={{ marginTop: 4 }}>
          {loading ? 'Creating account...' : 'Create account'}
        </button>
      </form>
    </AuthLayout>
  );
}
