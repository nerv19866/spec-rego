// L089-jwt-hs: io.jwt.verify_hs256, .verify_hs384, .verify_hs512 (DESIGN.md "Leaves").
// Expected outcomes are OPA v1.23.0's (v1/topdown/tokens.go builtinJWTVerifyHS).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (expr) => JSON.parse(run(`x := ${expr}`))[0].bindings.x;
const q = (text) => JSON.stringify(text);

const HS256 = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
  + '.eyJ1c2VyIjoiYWxpY2UiLCJhenAiOiJhbGljZSIsInN1Ym9yZGluYXRlcyI6W10sImhyIjpmYWxzZX0'
  + '.rz3jTY033z-NrKfwrK89_dcLF7TN4gwCMj-fVBDyLoM';
const HS384 = 'eyJhbGciOiJIUzM4NCJ9.eyJTY29wZXMiOlsiZm9vIiwiYmFyIl0sIm5iZiI6MTQ1MTYwNjQwMH0'
  + '.g98lHYzuqINVppLMoEZT7jlpX0IBSo9zKGoN9DhQg7Ua3YjLXbJMjzESjIHXOGLB';
const HS512 = 'eyJhbGciOiJIUzUxMiJ9.eyJTY29wZXMiOlsiZm9vIiwiYmFyIl0sIm5iZiI6MTQ1MTYwNjQwMH0'
  + '.F6-xviRhK2OLcJJHFivhQqMN_dgX5boDrwbVKkdo9flQQNk-AaKpH3uYycFvBEd_erVefcsri_PkL4fjLSZ7ZA';

test('a matching signature verifies, a wrong one or secret does not', () => {
  assert.equal(value(`io.jwt.verify_hs256(${q(HS256)}, "secret")`), true);
  assert.equal(value(`io.jwt.verify_hs384(${q(HS384)}, "secret")`), true);
  assert.equal(value(`io.jwt.verify_hs512(${q(HS512)}, "secret")`), true);
  assert.equal(value(`io.jwt.verify_hs256(${q(HS256)}, "Secret")`), false);
  assert.equal(value(`io.jwt.verify_hs256(${q(HS256.slice(0, -1))}A, "secret")`), false);
  // Each algorithm reads the token its own way: an HS256 token is not an HS512 one.
  assert.equal(value(`io.jwt.verify_hs512(${q(HS256)}, "secret")`), false);
  assert.equal(value(`io.jwt.verify_hs256(${q(HS512)}, "secret")`), false);
});

test('the header and payload are never read', () => {
  // Sections that are not JSON, and no algorithm anywhere: only the signature counts.
  assert.equal(value('io.jwt.verify_hs256("a.b.sbh7-OGGafGEtAYeHeo5APUejXcSJjSgpMkJURRbDuA", "secret")'), true);
  assert.equal(value('io.jwt.verify_hs384("a.b.h3Q8ogjsJJt48TXCs8GfvXsBYykwU6-b0OwCMAcOO5YjP1LhNU1_Z2Lnf492Xgy2", "secret")'), true);
  assert.equal(value('io.jwt.verify_hs256("a.b.aiPJj0Zmp01DpwC5-MhYvDnqj4maTJbFqtbi0BbbnLc", "")'), true);
  assert.equal(value('io.jwt.verify_hs256("..", "secret")'), false);
  assert.equal(value('io.jwt.verify_hs256("a.b.", "secret")'), false);
});

test('a token without three sections is a builtin error', () => {
  const fails = (expr, message) => {
    assert.throws(() => run(`x := ${expr}`, { strict: true }), (err) => {
      assert.deepEqual([err.name, err.code, err.message],
        ['RegoError', 'eval_builtin_error', message]);
      return true;
    });
    assert.equal(run(`x := ${expr}`), '[]');
  };
  fails('io.jwt.verify_hs256("abc", "secret")',
    'io.jwt.verify_hs256: encoded JWT had no period separators');
  fails(`io.jwt.verify_hs384(${q(HS384.split('.').slice(0, 2).join('.'))}, "secret")`,
    'io.jwt.verify_hs384: encoded JWT must have 3 sections, found 2');
  fails('io.jwt.verify_hs512("a.b.c.d", "secret")',
    'io.jwt.verify_hs512: encoded JWT must have 3 sections, found 4');
});

test('a non-string operand is a type error naming its position', () => {
  assert.equal(run('x := io.jwt.verify_hs256(input.n, "secret")', { input: '{"n":1}' }), '[]');
  assert.throws(
    () => run('x := io.jwt.verify_hs256("a.b.c", input.n)', { strict: true, input: '{"n":1}' }),
    (err) => {
      assert.deepEqual([err.name, err.code, err.message],
        ['RegoError', 'eval_type_error', 'io.jwt.verify_hs256: operand 2 must be string but got number']);
      return true;
    },
  );
});
