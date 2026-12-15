const test = require('node:test');
const assert = require('node:assert');
const { isValidEmail, isValidPassword, sanitizeEmail } = require('../src/utils/validation');

test('isValidEmail accepts normal emails', () => {
  assert.strictEqual(isValidEmail('a@b.com'), true);
});

test('isValidEmail rejects bad input', () => {
  for (const bad of ['', 'abc', 'a@b', 'a b@c.com', '@b.com', null, undefined, 42, {}]) {
    assert.strictEqual(isValidEmail(bad), false);
  }
});

test('isValidPassword accepts a strong password', () => {
  assert.strictEqual(isValidPassword('Passw0rdOK').valid, true);
});

test('isValidPassword explains what is missing', () => {
  assert.match(isValidPassword('Ab1').message, /8 characters/);
  assert.match(isValidPassword('lowercase1').message, /uppercase/);
  assert.match(isValidPassword('UPPERCASE1').message, /lowercase/);
  assert.match(isValidPassword('NoNumbersHere').message, /number/);
});

test('isValidPassword rejects non-strings without throwing', () => {
  assert.strictEqual(isValidPassword(undefined).valid, false);
  assert.strictEqual(isValidPassword(12345678).valid, false);
});

test('sanitizeEmail trims and lowercases', () => {
  assert.strictEqual(sanitizeEmail('  Foo@Bar.COM '), 'foo@bar.com');
});

test('sanitizeEmail returns empty string for non-strings', () => {
  assert.strictEqual(sanitizeEmail(undefined), '');
  assert.strictEqual(sanitizeEmail({ a: 1 }), '');
});
