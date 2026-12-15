// Turns Gemini's raw text into a clean list of findings.
// A broken response must never crash the app or look like a "clean" scan,
// so bad JSON throws (the controller refunds the credit) and bad items are fixed or dropped.

const SEVERITIES = ['HIGH', 'MEDIUM', 'LOW'];

const OWASP_TOP_10 = {
  A01: 'A01:2021 Broken Access Control',
  A02: 'A02:2021 Cryptographic Failures',
  A03: 'A03:2021 Injection',
  A04: 'A04:2021 Insecure Design',
  A05: 'A05:2021 Security Misconfiguration',
  A06: 'A06:2021 Vulnerable and Outdated Components',
  A07: 'A07:2021 Identification and Authentication Failures',
  A08: 'A08:2021 Software and Data Integrity Failures',
  A09: 'A09:2021 Security Logging and Monitoring Failures',
  A10: 'A10:2021 Server-Side Request Forgery',
};

function text(value, maxLength = 2000) {
  return typeof value === 'string' ? value.trim().slice(0, maxLength) : '';
}

function normalizeFinding(item, lineCount) {
  if (!item || typeof item !== 'object') return null;

  const type = text(item.type, 120);
  if (!type) return null;

  const severity = SEVERITIES.includes(String(item.severity).toUpperCase())
    ? String(item.severity).toUpperCase()
    : 'MEDIUM';

  let line = Number.parseInt(item.line, 10);
  if (!Number.isInteger(line) || line < 1 || (lineCount && line > lineCount)) {
    line = null;
  }

  const cweMatch = String(item.cwe || '').match(/CWE-(\d+)/i);
  const owaspMatch = String(item.owasp || '').match(/A(0[1-9]|10)/);

  return {
    line,
    severity,
    type,
    cwe: cweMatch ? `CWE-${cweMatch[1]}` : null,
    owasp: owaspMatch ? OWASP_TOP_10[`A${owaspMatch[1]}`] : null,
    problem: text(item.problem),
    attack: text(item.attack),
    fix: text(item.fix),
    vulnerableCode: text(item.vulnerableCode, 4000),
    fixedCode: text(item.fixedCode, 4000),
  };
}

function parseFindings(raw, lineCount) {
  const cleaned = String(raw || '').trim().replace(/^```(?:json)?\s*/i, '').replace(/```$/, '').trim();

  let data;
  try {
    data = JSON.parse(cleaned);
  } catch {
    throw new Error('AI response was not valid JSON');
  }

  // accept { "vulnerabilities": [...] } as well as a bare array
  if (data && !Array.isArray(data) && Array.isArray(data.vulnerabilities)) {
    data = data.vulnerabilities;
  }

  if (!Array.isArray(data)) {
    throw new Error('AI response was not a list of findings');
  }

  return data.map(item => normalizeFinding(item, lineCount)).filter(Boolean);
}

module.exports = { parseFindings, OWASP_TOP_10 };
