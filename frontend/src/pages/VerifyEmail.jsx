import React, { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import api from '../api/client';
import LoadingSpinner from '../components/LoadingSpinner';
import AuthLayout from '../components/AuthLayout';

const TITLES = {
  verifying: 'Verifying your email',
  success: 'Email verified',
  error: 'Verification failed',
};

export default function VerifyEmail() {
  const [params] = useSearchParams();
  const token = params.get('token');
  const [status, setStatus] = useState(token ? 'verifying' : 'error');
  const [message, setMessage] = useState(token ? '' : 'No verification token found in the link.');

  // the token is single-use, so make sure we only send it once (StrictMode runs effects twice in dev)
  const sent = useRef(false);

  useEffect(() => {
    if (!token || sent.current) return;
    sent.current = true;
    api.post('/auth/verify-email', { token }).then(({ ok, data, error }) => {
      setStatus(ok ? 'success' : 'error');
      setMessage(ok ? (data.message || 'Email verified. You can now sign in.') : error);
    });
  }, [token]);

  return (
    <AuthLayout title={TITLES[status]}>
      <div style={{ marginTop: 14 }}>
        {status === 'verifying' && (
          <div className="row">
            <LoadingSpinner size={18} />
            <p className="muted small">This only takes a moment.</p>
          </div>
        )}

        {status === 'success' && (
          <>
            <div className="success-msg">{message}</div>
            <Link to="/login" className="btn btn-primary btn-block">Sign in</Link>
          </>
        )}

        {status === 'error' && (
          <>
            <div className="error-msg" role="alert">{message}</div>
            <Link to="/login" className="btn btn-ghost btn-block">Back to sign in</Link>
          </>
        )}
      </div>
    </AuthLayout>
  );
}
