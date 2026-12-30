import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { APIs, throwsCode, nodeResponse, fetchHeaders, STRICT_CSP } from './helpers.mjs';

const ACTIVE = { 'default-src': ["'self'"], 'script-src': ["'self'"] };
const STRICTER = { 'default-src': ["'none'"], 'script-src': ["'nonce-abcdefgh1234'"], 'report-uri': '/csp-report' };

for (const [label, api] of APIs.map((api, i) => [i === 0 ? 'ESM' : 'CJS', api])) {
  const { buildSecurityHeaders, applySecurityHeaders, CODE } = api;

  test(label + ': dual CSP emits an active and a report-only header at once', () => {
    const headers = buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: STRICTER } });
    assert.equal(headers['Content-Security-Policy'], "default-src 'self'; script-src 'self'");
    assert.equal(headers['Content-Security-Policy-Report-Only'], "default-src 'none'; script-src 'nonce-abcdefgh1234'; report-uri /csp-report");
    assert.equal(Object.isFrozen(headers), true);
  });

  test(label + ': a strict preset can be measured beside an older policy', () => {
    const headers = buildSecurityHeaders({
      csp: { policy: "default-src 'self' https:", reportOnlyPolicy: { preset: 'strict', nonces: 'abcdefgh1234', 'report-uri': '/csp-report' } }
    });
    assert.equal(headers['Content-Security-Policy'], "default-src 'self' https:");
    assert.equal(headers['Content-Security-Policy-Report-Only'], api.buildCsp({ 'report-uri': '/csp-report' }, { preset: 'strict', nonces: 'abcdefgh1234' }));
    // The preset of the active policy stays with the active policy.
    const other = buildSecurityHeaders({ csp: { preset: 'strict', reportOnlyPolicy: { 'default-src': ["'none'"] } } });
    assert.equal(other['Content-Security-Policy'], api.buildCsp({}, { preset: 'strict' }));
    assert.equal(other['Content-Security-Policy-Report-Only'], "default-src 'none'");
  });

  test(label + ': a finished policy string can be read again', () => {
    const strict = api.buildCsp({}, { preset: 'strict' });
    assert.match(strict, /upgrade-insecure-requests/);
    assert.equal(api.buildCsp(strict), strict);
    assert.equal(api.buildCsp([strict, { 'report-uri': '/csp-report' }]), strict.replace('; upgrade', '; report-uri /csp-report; upgrade'));
    throwsCode(() => api.buildCsp('upgrade-insecure-requests 1'), CODE.CSP_SOURCE);
    const headers = buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: strict } });
    assert.equal(headers['Content-Security-Policy-Report-Only'], strict);
  });

  test(label + ': the same nonce lands in both policies', () => {
    const headers = buildSecurityHeaders({
      csp: { preset: 'strict', nonces: 'abcdefgh1234', reportOnlyPolicy: { 'default-src': ["'none'"] } }
    });
    const active = headers['Content-Security-Policy'];
    const reportOnly = headers['Content-Security-Policy-Report-Only'];
    assert.match(active, /'nonce-abcdefgh1234'/);
    assert.match(reportOnly, /'nonce-abcdefgh1234'/);
    assert.match(active, /'strict-dynamic'/);
    assert.match(reportOnly, /'strict-dynamic'/);
  });

  test(label + ': nonces and hashes written inside the active policy count for both', () => {
    const hash = "'sha256-YWJjZA=='";
    const headers = buildSecurityHeaders({
      csp: { policy: { ...ACTIVE, nonces: 'abcdefgh1234', hashes: hash }, reportOnlyPolicy: { 'default-src': ["'none'"] } }
    });
    for (const name of ['Content-Security-Policy', 'Content-Security-Policy-Report-Only']) {
      assert.match(headers[name], /'nonce-abcdefgh1234'/);
      assert.ok(headers[name].includes(hash));
    }
    const none = buildSecurityHeaders({ csp: { policy: ACTIVE, nonces: 'abcdefgh1234', reportOnlyPolicy: { 'script-src': ["'none'"], nonces: [] } } });
    assert.equal(none['Content-Security-Policy-Report-Only'], "script-src 'none'");
  });

  test(label + ': a report-only policy without directives is refused', () => {
    for (const empty of [{}, '', []]) {
      throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: empty } }), CODE.INVALID_INPUT);
    }
  });

  test(label + ': reporting destinations are kept in both policies', () => {
    const headers = buildSecurityHeaders({
      csp: {
        policy: { 'default-src': ["'self'"], 'report-uri': '/active-report' },
        reportOnlyPolicy: { 'default-src': ["'none'"], 'report-to': 'csp-endpoint' }
      }
    });
    assert.match(headers['Content-Security-Policy'], /report-uri \/active-report/);
    assert.match(headers['Content-Security-Policy-Report-Only'], /report-to csp-endpoint/);
  });

  test(label + ': reportOnlyPolicy accepts string and array forms', () => {
    const fromString = buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: "default-src 'none'; report-uri /csp-report" } });
    assert.equal(fromString['Content-Security-Policy-Report-Only'], "default-src 'none'; report-uri /csp-report");
    const fromArray = buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: ["default-src 'none'", { 'report-uri': '/csp-report' }] } });
    assert.equal(fromArray['Content-Security-Policy-Report-Only'], "default-src 'none'; report-uri /csp-report");
  });

  test(label + ': reportOnly plus reportOnlyPolicy is refused (active policy would be dropped)', () => {
    throwsCode(
      () => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnly: true, reportOnlyPolicy: STRICTER } }),
      CODE.INVALID_INPUT
    );
  });

  test(label + ': null or false reportOnlyPolicy is refused instead of silently skipped', () => {
    throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: null } }), CODE.INVALID_INPUT);
    throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: false } }), CODE.INVALID_INPUT);
  });

  test(label + ': keys that would mean nothing in reportOnlyPolicy are refused', () => {
    for (const key of ['reportOnly', 'reportOnlyPolicy', 'policy']) {
      throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: { 'default-src': ["'none'"], [key]: true } } }), CODE.INVALID_INPUT);
    }
    // buildCsp does not read options inside a list, so they are not dropped without a word.
    for (const key of ['preset', 'nonces', 'hashes', 'strictDynamic', 'reportOnly', 'reportOnlyPolicy', 'policy']) {
      throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: [{ 'default-src': ["'none'"], [key]: true }] } }), CODE.INVALID_INPUT);
    }
  });

  test(label + ': reportOnlyPolicy without an active policy is refused', () => {
    throwsCode(() => buildSecurityHeaders({ csp: { reportOnlyPolicy: STRICTER } }), CODE.INVALID_INPUT);
  });

  test(label + ': an invalid report-only policy fails the whole call, nothing partial escapes', () => {
    throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: { 'default-src': [123] } } }), CODE.CSP_SOURCE);
    throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: "default-src 'none'\r\nX-Evil: 1" } }), CODE.CRLF);
    throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: "default-src 'none', script-src 'self'" } }), CODE.CSP_SOURCE);
    throwsCode(() => buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: 42 } }), CODE.INVALID_INPUT);
  });

  test(label + ': behavior without the new key is unchanged byte for byte', () => {
    const plain = buildSecurityHeaders({ csp: { policy: ACTIVE } });
    assert.deepEqual(Object.keys(plain).filter((k) => k.toLowerCase().includes('content-security')), ['Content-Security-Policy']);
    assert.equal(plain['Content-Security-Policy'], "default-src 'self'; script-src 'self'");
    const reportOnly = buildSecurityHeaders({ csp: { policy: STRICT_CSP, reportOnly: true } });
    assert.deepEqual(Object.keys(reportOnly).filter((k) => k.toLowerCase().includes('content-security')), ['Content-Security-Policy-Report-Only']);
    assert.equal(reportOnly['Content-Security-Policy-Report-Only'], STRICT_CSP);
    assert.equal('Content-Security-Policy' in reportOnly, false);
    const disabled = buildSecurityHeaders({ csp: false });
    assert.equal(Object.keys(disabled).some((k) => k.toLowerCase().includes('content-security')), false);
    const undef = buildSecurityHeaders({ csp: { policy: ACTIVE, reportOnlyPolicy: undefined } });
    assert.deepEqual(undef, plain);
  });

  test(label + ': both CSP headers reach Node response, Fetch Headers and plain record targets', () => {
    const options = { csp: { policy: ACTIVE, reportOnlyPolicy: STRICTER } };
    const res = nodeResponse();
    applySecurityHeaders(res, options);
    assert.equal(res.getHeader('Content-Security-Policy'), "default-src 'self'; script-src 'self'");
    assert.equal(res.getHeader('Content-Security-Policy-Report-Only'), "default-src 'none'; script-src 'nonce-abcdefgh1234'; report-uri /csp-report");
    const fetch = fetchHeaders();
    applySecurityHeaders(fetch, options);
    assert.equal(fetch.get('content-security-policy'), "default-src 'self'; script-src 'self'");
    assert.equal(fetch.get('content-security-policy-report-only'), "default-src 'none'; script-src 'nonce-abcdefgh1234'; report-uri /csp-report");
    const record = {};
    applySecurityHeaders(record, options);
    assert.equal(record['Content-Security-Policy'], "default-src 'self'; script-src 'self'");
    assert.equal(record['Content-Security-Policy-Report-Only'], "default-src 'none'; script-src 'nonce-abcdefgh1234'; report-uri /csp-report");
  });
}

test('a real local HTTP server sends both CSP headers and fetch reads both', async () => {
  const { buildSecurityHeaders, applySecurityHeaders } = APIs[0];
  const options = {
    csp: {
      policy: { 'default-src': ["'self'"], 'script-src': ["'self'"] },
      reportOnlyPolicy: { 'default-src': ["'none'"], 'report-uri': '/csp-report' }
    }
  };
  const expected = buildSecurityHeaders(options);
  const server = createServer((req, res) => {
    applySecurityHeaders(res, options);
    res.end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const response = await fetch('http://127.0.0.1:' + port + '/');
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-security-policy'), expected['Content-Security-Policy']);
    assert.equal(response.headers.get('content-security-policy-report-only'), expected['Content-Security-Policy-Report-Only']);
    assert.equal(response.headers.get('content-security-policy'), "default-src 'self'; script-src 'self'");
    assert.equal(response.headers.get('content-security-policy-report-only'), "default-src 'none'; report-uri /csp-report");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
