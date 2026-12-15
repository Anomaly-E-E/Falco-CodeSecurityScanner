import React from 'react';

const LABELS = { HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };

export default function SeverityBadge({ severity }) {
  const level = LABELS[severity] ? severity : 'LOW';
  return (
    <span className={`tag tag-${level.toLowerCase()}`}>
      {LABELS[level]}
    </span>
  );
}
