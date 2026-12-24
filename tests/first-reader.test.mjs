import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');

for (const [kind, api] of [['esm', esm], ['cjs', cjs]]) {
  // RFC 9651 dictionary keys start with a lowercase letter or "*". A browser
  // drops the whole Permissions-Policy header when one key is not valid.
  test('Permissions-Policy names must be structured field keys (' + kind + ')', () => {
    for (const name of ['Camera', 'camera!', '1camera', '-camera']) {
      assert.throws(() => api.buildSecurityHeaders({ permissionsPolicy: { [name]: [] } }), { code: api.CODE.INVALID_INPUT }, name);
    }
    const headers = api.buildSecurityHeaders({ permissionsPolicy: { 'ch-ua': [], camera: ['self'] } });
    assert.equal(headers['Permissions-Policy'], 'camera=(self), ch-ua=()');
  });

  // delta-seconds is 1*DIGIT, and String(1e21) is "1e+21".
  test('max-age never uses exponent notation (' + kind + ')', () => {
    assert.throws(() => api.buildSecurityHeaders({ hsts: { maxAge: 1e21 } }), { code: api.CODE.INVALID_INPUT });
    assert.throws(() => api.serializeSafeCookie('a', 'b', { maxAge: 1e21 }), { code: api.CODE.COOKIE_ATTRIBUTE });
  });

  test('auditCsp is linear in the number of directives (' + kind + ')', () => {
    const policy = Array.from({ length: 64000 }, (_, i) => 'a' + i.toString(36) + ' b').join(';') + ';img-src http://x.example';
    const start = process.cpuUsage();
    const report = api.auditCsp(policy);
    const used = process.cpuUsage(start);
    assert.ok(report.findings.some((finding) => finding.id === 'INSECURE_SCHEME'));
    assert.ok((used.user + used.system) / 1e6 < 1.5, 'audit took too long');
  });
}
