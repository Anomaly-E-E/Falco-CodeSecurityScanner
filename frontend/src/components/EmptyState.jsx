import React from 'react';

export default function EmptyState({ message }) {
  return (
    <p className="muted small" style={{ textAlign: 'center', padding: '40px 16px' }}>
      {message}
    </p>
  );
}
