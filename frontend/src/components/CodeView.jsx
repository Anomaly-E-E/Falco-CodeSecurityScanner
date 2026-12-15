import React, { useMemo } from 'react';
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
  const el = document.getElementById(`code-line-${line}`);
  if (!el) return;
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  // restart the flash animation even if the same line is clicked twice
  el.classList.remove('flash');
  void el.offsetWidth;
  el.classList.add('flash');
}

export default function CodeView({ code, vulnerabilities = [] }) {
  const flagged = useMemo(() => flaggedLines(vulnerabilities), [vulnerabilities]);
  const lines = useMemo(() => code.split('\n'), [code]);

  return (
    <div className="glass code-view">
      {lines.map((text, i) => {
        const lineNumber = i + 1;
        const severity = flagged[lineNumber];
        return (
          <div
            key={lineNumber}
            id={`code-line-${lineNumber}`}
            className={`code-line ${severity ? `hl-${severity.toLowerCase()}` : ''}`}
          >
            <span className="code-line-num">{lineNumber}</span>
            <span className="code-line-text">{text || ' '}</span>
          </div>
        );
      })}
    </div>
  );
}
