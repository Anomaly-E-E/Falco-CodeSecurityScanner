const test = require('node:test');
const assert = require('node:assert');
const { parseFindings } = require('../src/utils/findings');

const goodFinding = {
  line: 3,
  severity: 'HIGH',
  type: 'SQL Injection',
  cwe: 'CWE-89',
  owasp: 'A03',
  problem: 'User input goes straight into the query.',
  attack: "Send ' OR 1=1 -- as the username.",
  fix: 'Use a parameterized query.',
  vulnerableCode: 'cursor.execute("SELECT * FROM users WHERE name = \'" + name + "\'")',
  fixedCode: 'cursor.execute("SELECT * FROM users WHERE name = %s", (name,))',
};

test('parses a valid JSON array', () => {
  const result = parseFindings(JSON.stringify([goodFinding]), 10);
  assert.strictEqual(result.length, 1);
  assert.strictEqual(result[0].type, 'SQL Injection');
  assert.strictEqual(result[0].severity, 'HIGH');
  assert.strictEqual(result[0].line, 3);
  assert.strictEqual(result[0].fixedCode, goodFinding.fixedCode);
});

test('returns an empty list for []', () => {
  assert.deepStrictEqual(parseFindings('[]', 10), []);
});

test('strips ```json code fences', () => {
  const raw = '```json\n' + JSON.stringify([goodFinding]) + '\n```';
  assert.strictEqual(parseFindings(raw, 10).length, 1);
});

test('accepts a { vulnerabilities: [...] } wrapper', () => {
  const raw = JSON.stringify({ vulnerabilities: [goodFinding] });
  assert.strictEqual(parseFindings(raw, 10).length, 1);
});

test('throws on text that is not JSON', () => {
  assert.throws(() => parseFindings('Sorry, I cannot help with that.', 10), /not valid JSON/);
});

test('throws on an empty response', () => {
  assert.throws(() => parseFindings('', 10));
});

test('throws when the JSON is an object instead of a list', () => {
  assert.throws(() => parseFindings('{"line": 1}', 10), /not a list/);
});

test('unknown severity falls back to MEDIUM and lowercase is accepted', () => {
  const result = parseFindings(JSON.stringify([
    { ...goodFinding, severity: 'CRITICAL' },
    { ...goodFinding, severity: 'low' },
  ]), 10);
  assert.strictEqual(result[0].severity, 'MEDIUM');
  assert.strictEqual(result[1].severity, 'LOW');
});

test('line numbers outside the code become null', () => {
  const result = parseFindings(JSON.stringify([
    { ...goodFinding, line: 99 },
    { ...goodFinding, line: 0 },
    { ...goodFinding, line: 'abc' },
    { ...goodFinding, line: '4' },
  ]), 10);
  assert.deepStrictEqual(result.map(f => f.line), [null, null, null, 4]);
});

test('drops items without a type and non-object items', () => {
  const result = parseFindings(JSON.stringify([
    goodFinding,
    { ...goodFinding, type: '' },
    'just a string',
    null,
  ]), 10);
  assert.strictEqual(result.length, 1);
});

test('normalizes CWE and OWASP tags', () => {
  const result = parseFindings(JSON.stringify([
    { ...goodFinding, cwe: 'cwe-79: Cross-site Scripting', owasp: 'A03:2021-Injection' },
    { ...goodFinding, cwe: 'not a cwe', owasp: 'A11' },
  ]), 10);
  assert.strictEqual(result[0].cwe, 'CWE-79');
  assert.strictEqual(result[0].owasp, 'A03:2021 Injection');
  assert.strictEqual(result[1].cwe, null);
  assert.strictEqual(result[1].owasp, null);
});

test('missing text fields become empty strings', () => {
  const result = parseFindings(JSON.stringify([{ type: 'XSS', line: 1 }]), 10);
  assert.strictEqual(result[0].problem, '');
  assert.strictEqual(result[0].fixedCode, '');
  assert.strictEqual(result[0].cwe, null);
});
