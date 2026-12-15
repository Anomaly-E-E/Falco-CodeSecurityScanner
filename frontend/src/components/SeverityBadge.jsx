import React from 'react';
import { normalizeSeverity } from '../utils/severity';

const LABELS = { HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };

export default function SeverityBadge({ severity }) {
  const level = normalizeSeverity(severity);
  return (
    <span className={`tag tag-${level.toLowerCase()}`}>
      {LABELS[level]}
    </span>
  );
}
