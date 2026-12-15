import React from 'react';

export default function LoadingSpinner({ size = 22 }) {
  return (
    <div style={{
      width: size,
      height: size,
      border: '2px solid var(--border-strong)',
      borderTopColor: 'var(--accent)',
      borderRadius: '50%',
      animation: 'spin 0.7s linear infinite',
      flexShrink: 0,
    }} />
  );
}
