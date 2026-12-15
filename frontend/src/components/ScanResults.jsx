import React, { useState, useMemo } from 'react';
import VulnerabilityCard from './VulnerabilityCard';
import LanguageTag from './LanguageTag';
import { normalizeSeverity, normalizeLine } from '../utils/severity';

const SEVERITY_ORDER = { HIGH: 0, MEDIUM: 1, LOW: 2 };
const LEVELS = [
  { key: 'HIGH', label: 'High' },
  { key: 'MEDIUM', label: 'Medium' },
  { key: 'LOW', label: 'Low' },
];

export default function ScanResults({ vulnerabilities, language, onLineClick }) {
  const [sortBy, setSortBy] = useState('severity');

  // id keeps each card's open/closed state attached to the right finding when re-sorting
  const items = useMemo(() => vulnerabilities.map((v, i) => ({
    ...v,
    id: i,
    severity: normalizeSeverity(v.severity),
    line: normalizeLine(v.line),
  })), [vulnerabilities]);

  const counts = useMemo(() => {
    const result = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const v of items) result[v.severity]++;
    return result;
  }, [items]);

  const sorted = useMemo(() => {
    const copy = [...items];
    if (sortBy === 'severity') {
      copy.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
    } else {
      copy.sort((a, b) => (a.line ?? Infinity) - (b.line ?? Infinity));
    }
    return copy;
  }, [items, sortBy]);

  const total = items.length;

  return (
    <div>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 14 }}>
          <div className="row">
            <LanguageTag language={language} />
            <span style={{ fontWeight: 500 }}>
              {total === 0 ? 'No issues found' : `${total} issue${total === 1 ? '' : 's'} found`}
            </span>
          </div>
          {total > 1 && (
            <div className="row small" style={{ gap: 4 }}>
              <span className="muted">Sort by</span>
              {['severity', 'line'].map(option => (
                <button
                  key={option}
                  type="button"
                  aria-pressed={sortBy === option}
                  className={`btn btn-small ${sortBy === option ? 'btn-ghost' : 'btn-link'}`}
                  onClick={() => setSortBy(option)}
                >
                  {option === 'severity' ? 'Severity' : 'Line'}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="stats">
          {LEVELS.map(({ key, label }) => (
            <div key={key} className={`stat ${counts[key] ? `stat-${key.toLowerCase()}` : ''}`}>
              <div className="stat-count">{counts[key]}</div>
              <div className="small muted">{label}</div>
            </div>
          ))}
        </div>
      </div>

      {sorted.map(v => (
        <VulnerabilityCard key={v.id} vuln={v} onLineClick={onLineClick} />
      ))}
    </div>
  );
}
