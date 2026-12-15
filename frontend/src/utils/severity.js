const SEVERITIES = ['HIGH', 'MEDIUM', 'LOW'];

// older scans can have lowercase or missing severity, or line as a string
export function normalizeSeverity(severity) {
  const upper = String(severity || '').toUpperCase();
  return SEVERITIES.includes(upper) ? upper : 'MEDIUM';
}

export function normalizeLine(line) {
  const n = Number(line);
  return Number.isInteger(n) && n > 0 ? n : null;
}
