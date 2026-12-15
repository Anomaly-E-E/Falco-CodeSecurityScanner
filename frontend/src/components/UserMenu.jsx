import React, { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';

export default function UserMenu({ email, onLogout }) {
  const [open, setOpen] = useState(false);
  const wrapper = useRef(null);
  const button = useRef(null);

  useEffect(() => {
    if (!open) return;

    function handleClick(e) {
      if (wrapper.current && !wrapper.current.contains(e.target)) setOpen(false);
    }
    function handleKey(e) {
      if (e.key === 'Escape') {
        setOpen(false);
        button.current?.focus();
      }
    }

    document.addEventListener('mousedown', handleClick);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleClick);
      document.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const initial = (email || '?').charAt(0).toUpperCase();
  const close = () => setOpen(false);

  return (
    <div className="user-menu" ref={wrapper}>
      <button
        ref={button}
        type="button"
        className="avatar"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Account menu"
        onClick={() => setOpen(o => !o)}
      >
        {initial}
      </button>

      {open && (
        <div className="dropdown glass" role="menu">
          <div className="dropdown-header">
            <p className="small faint">Signed in as</p>
            <p className="dropdown-email">{email}</p>
          </div>
          <Link to="/account" className="dropdown-item" role="menuitem" onClick={close}>Account</Link>
          <div className="dropdown-sep" />
          <button type="button" className="dropdown-item" role="menuitem" onClick={onLogout}>Sign out</button>
        </div>
      )}
    </div>
  );
}
