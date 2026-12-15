import React from 'react';

export default function CreditsBadge({ credits }) {
  const known = credits !== null && credits !== undefined;
  const empty = known && credits <= 0;
  const low = known && !empty && credits <= 2;

  return (
    <span
      className={`credits-pill ${empty ? 'empty' : low ? 'low' : ''}`}
      title={empty ? 'You have no scans left' : undefined}
    >
      <span className="credits-dot" aria-hidden="true" />
      <span><strong>{known ? credits : '-'}</strong> {credits === 1 ? 'credit' : 'credits'}</span>
    </span>
  );
}
