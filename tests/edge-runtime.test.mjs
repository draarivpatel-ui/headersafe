import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('../src/index.mjs', import.meta.url), 'utf8');

test('edge entry has no statically resolvable Node crypto import', () => {
  assert.equal(source.includes("from 'node:crypto'"), false);
  assert.equal(source.includes('from "node:crypto"'), false);
  assert.equal(source.includes("import('node:crypto')"), false);
  assert.equal(source.includes('import("node:crypto")'), false);
});

test('edge entry uses Web Crypto first and keeps a Node fallback', () => {
  assert.equal(source.includes('globalThis.crypto'), true);
  assert.equal(source.includes('nodeCryptoSpecifier'), true);
});
