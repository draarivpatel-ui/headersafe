import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pkg = require('../package.json');
const read = (file) => readFileSync(new URL('../' + file, import.meta.url), 'utf8').replaceAll('\r\n', '\n');

const rootNames = [
  'CODE', 'HeaderSafeError', 'assertSafeHeaderName', 'assertSafeHeaderValue',
  'hasCrlf', 'mergeVary', 'buildCsp', 'parseCsp', 'auditCsp', 'generateNonce',
  'createCorsPolicy', 'validateCorsOrigin', 'serializeSafeCookie', 'parseSetCookie',
  'auditSetCookie', 'buildSecurityHeaders', 'applyHeaderRecord', 'applySecurityHeaders',
  'toFetchHeaders', 'fromFetchHeaders', 'isNodeResponse', 'isFetchHeaders',
  'withSecurityHeaders'
].sort();
const subpaths = {
  './csp': ['CODE', 'HeaderSafeError', 'assertSafeHeaderName', 'assertSafeHeaderValue', 'hasCrlf', 'buildCsp', 'parseCsp', 'auditCsp', 'generateNonce', 'default'].sort(),
  './cors': ['CODE', 'HeaderSafeError', 'assertSafeHeaderName', 'assertSafeHeaderValue', 'mergeVary', 'createCorsPolicy', 'validateCorsOrigin', 'applyHeaderRecord', 'default'].sort(),
  './cookies': ['CODE', 'HeaderSafeError', 'serializeSafeCookie', 'parseSetCookie', 'auditSetCookie', 'default'].sort(),
  './headers': ['CODE', 'HeaderSafeError', 'buildSecurityHeaders', 'applySecurityHeaders', 'applyHeaderRecord', 'toFetchHeaders', 'fromFetchHeaders', 'withSecurityHeaders', 'default'].sort(),
  './adapters': ['CODE', 'HeaderSafeError', 'isNodeResponse', 'isFetchHeaders', 'applyHeaderRecord', 'toFetchHeaders', 'fromFetchHeaders', 'withSecurityHeaders', 'default'].sort()
};

test('root declarations are split for ESM and CommonJS', async () => {
  const entry = pkg.exports['.'];
  assert.equal(entry.import?.types, './types/index.d.ts');
  assert.equal(entry.require?.types, './types/index.d.cts');
  assert.doesNotMatch(read('./types/index.d.ts'), /export default headersafe;/);
  assert.match(read('./types/index.d.cts'), /export default headersafe;/);
  const esm = await import(pkg.name);
  const cjs = require(pkg.name);
  assert.deepEqual(Object.keys(esm).sort(), rootNames);
  assert.deepEqual(Object.keys(cjs).sort(), [...rootNames, 'default'].sort());
});

for (const [path, names] of Object.entries(subpaths)) {
  test('subpath declarations match runtime shape for ' + path, async () => {
    const entry = pkg.exports[path];
    assert.equal(entry.require?.types, './types/index.d.cts');
    assert.equal(entry.require?.default, './cjs/index.cjs');
    assert.equal(typeof entry.import?.types, 'string');
    assert.notEqual(entry.import.types, './types/index.d.ts');
    assert.ok(entry.import.types.endsWith(path.slice(1) + '.d.ts'));
    const name = pkg.name + path.slice(1);
    const esm = await import(name);
    const cjs = require(name);
    assert.deepEqual(Object.keys(esm).sort(), names);
    assert.deepEqual(Object.keys(cjs).sort(), [...rootNames, 'default'].sort());
  });
}
