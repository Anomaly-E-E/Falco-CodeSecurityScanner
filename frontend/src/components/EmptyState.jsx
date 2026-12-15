import React from 'react';

export default function EmptyState({ title, message, children }) {
  return (
    <div className="center-state">
      {title && <p className="h3">{title}</p>}
      {message && <p className="muted small" style={{ maxWidth: 340 }}>{message}</p>}
      {children}
    </div>
  );
}
