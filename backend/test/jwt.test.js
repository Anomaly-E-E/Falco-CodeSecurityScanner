const test = require('node:test');
const assert = require('node:assert');
const { generateToken, verifyToken, generateVerificationToken } = require('../src/utils/jwt');

test('token round trip keeps the payload', () => {
  process.env.JWT_SECRET = 'test-secret';
  const token = generateToken({ userId: 'u1', email: 'a@b.com' });
  const decoded = verifyToken(token);
  assert.strictEqual(decoded.userId, 'u1');
  assert.strictEqual(decoded.email, 'a@b.com');
});

test('verifyToken rejects a tampered token', () => {
  process.env.JWT_SECRET = 'test-secret';
  const token = generateToken({ userId: 'u1' });
  assert.throws(() => verifyToken(token + 'x'), /Invalid or expired token/);
});

test('verifyToken rejects a token signed with another secret', () => {
  process.env.JWT_SECRET = 'secret-one';
  const token = generateToken({ userId: 'u1' });
  process.env.JWT_SECRET = 'secret-two';
  assert.throws(() => verifyToken(token), /Invalid or expired token/);
});

test('generateToken throws without JWT_SECRET', () => {
  delete process.env.JWT_SECRET;
  assert.throws(() => generateToken({ userId: 'u1' }), /JWT_SECRET/);
});

test('verification tokens are 64 hex chars and unique', () => {
  const a = generateVerificationToken();
  assert.match(a, /^[0-9a-f]{64}$/);
  assert.notStrictEqual(a, generateVerificationToken());
});
