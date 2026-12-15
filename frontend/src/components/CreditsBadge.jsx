import React from 'react';

export default function CreditsBadge({ credits }) {
  let className = 'tag';
  if (credits !== null && credits <= 0) className += ' tag-high';
  else if (credits !== null && credits <= 2) className += ' tag-medium';

  return (
    <span className={className}>
      {credits ?? '-'} {credits === 1 ? 'credit' : 'credits'}
    </span>
  );
}
