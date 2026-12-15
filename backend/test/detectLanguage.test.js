const test = require('node:test');
const assert = require('node:assert');
const { detectLanguage } = require('../src/services/scanService');

test('detects C/C++', () => {
  assert.strictEqual(detectLanguage('#include <stdio.h>\nint main() {}'), 'c/c++');
});

test('detects Java', () => {
  assert.strictEqual(detectLanguage('public class Main { }'), 'java');
});

test('detects Python', () => {
  assert.strictEqual(detectLanguage('def add(a, b):\n    return a + b'), 'python');
});

test('detects JavaScript', () => {
  assert.strictEqual(detectLanguage('const x = require("fs");'), 'javascript');
});

test('returns unknown for plain text', () => {
  assert.strictEqual(detectLanguage('hello world'), 'unknown');
});
