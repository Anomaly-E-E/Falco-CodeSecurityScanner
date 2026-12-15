import React from 'react';
import { normalizeSeverity, normalizeLine } from '../utils/severity';

const SEVERITY_RANK = { HIGH: 3, MEDIUM: 2, LOW: 1 };

// map of line number -> worst severity on that line
function flaggedLines(vulnerabilities) {
  const lines = {};
  for (const v of vulnerabilities) {
    const line = normalizeLine(v.line);
    if (!line) continue;
    const severity = normalizeSeverity(v.severity);
    const current = lines[line];
    if (!current || SEVERITY_RANK[severity] > SEVERITY_RANK[current]) {
      lines[line] = severity;
    }
  }
  return lines;
}

export function scrollToLine(line) {
  document.getElementById(`code-line-${line}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

export default function CodeView({ code, vulnerabilities = [] }) {
  const flagged = flaggedLines(vulnerabilities);
  const lines = code.split('\n');

  return (
    <div className="code-block" style={{ padding: '10px 0', maxHeight: 460, overflow: 'auto' }}>
      {lines.map((text, i) => {
        const lineNumber = i + 1;
        const severity = flagged[lineNumber];
        const level = severity ? severity.toLowerCase() : null;

        return (
          <div
            key={lineNumber}
            id={`code-line-${lineNumber}`}
            style={{
              display: 'flex',
              background: level ? `var(--${level}-soft)` : 'transparent',
              borderLeft: `3px solid ${level ? `var(--${level})` : 'transparent'}`,
            }}
          >
            <span style={{
              width: 44,
              flexShrink: 0,
              textAlign: 'right',
              paddingRight: 12,
              color: level ? `var(--${level})` : 'var(--text-faint)',
              userSelect: 'none',
            }}>
              {lineNumber}
            </span>
            <span style={{ paddingRight: 14 }}>{text || ' '}</span>
          </div>
        );
      })}
    </div>
  );
}
