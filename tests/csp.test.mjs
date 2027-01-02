import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { APIs, esm, throwsCode, STRICT_CSP } from './helpers.mjs';

for (const [label, api] of APIs.map((api, i) => [i === 0 ? 'ESM' : 'CJS', api])) {
  const { buildCsp, parseCsp, auditCsp, generateNonce, CODE } = api;

  test(label + ': buildCsp strict preset denies by default', () => {
    const header = buildCsp({ preset: 'strict' });
    assert.match(header, /default-src 'none'/);
    assert.match(header, /object-src 'none'/);
    assert.match(header, /base-uri 'none'/);
    assert.match(header, /frame-ancestors 'none'/);
    assert.match(header, /upgrade-insecure-requests/);
    assert.equal(header.includes('\n'), false);
    assert.equal(header.includes('\r'), false);
  });

  test(label + ': buildCsp preserves directive ordering', () => {
    const header = buildCsp({ 'img-src': ['https://a.example'], 'default-src': ["'none'"] });
    assert.ok(header.indexOf('default-src') < header.indexOf('img-src'));
    assert.equal(header, "default-src 'none'; img-src https://a.example");
  });

  test(label + ': buildCsp merges string policies', () => {
    const header = buildCsp("default-src 'self'; img-src data:");
    assert.equal(header, "default-src 'self'; img-src data:");
  });

  test(label + ': buildCsp merges array policies', () => {
    const header = buildCsp(["default-src 'self'", "img-src https://cdn.example"]);
    assert.equal(header, "default-src 'self'; img-src https://cdn.example");
  });

  test(label + ': buildCsp merges array policies with boolean directives', () => {
    const header = buildCsp([
      { 'default-src': ["'none'"], 'upgrade-insecure-requests': true },
      'img-src https://cdn.example'
    ]);
    assert.equal(header, "default-src 'none'; img-src https://cdn.example; upgrade-insecure-requests");
  });

  test(label + ': buildCsp honors inline build options in the policy object', () => {
    const header = buildCsp({ preset: 'strict', nonces: 'abcdefgh1234' });
    assert.match(header, /'nonce-abcdefgh1234'/);
    assert.doesNotMatch(header, /(?:^|; )nonces /);
    const audited = auditCsp({ preset: 'strict', nonces: 'abcdefgh1234' });
    assert.equal(audited.ok, true);
    assert.equal(audited.directives.nonces, undefined);
  });

  test(label + ': buildCsp accepts boolean directives', () => {
    const header = buildCsp({ 'upgrade-insecure-requests': true, 'block-all-mixed-content': true });
    assert.equal(header, 'upgrade-insecure-requests; block-all-mixed-content');
  });

  test(label + ': buildCsp accepts parsed bare directives', () => {
    const parsed = parseCsp('upgrade-insecure-requests; sandbox');
    assert.deepEqual(parsed['upgrade-insecure-requests'], []);
    assert.deepEqual(parsed.sandbox, []);
    assert.equal(buildCsp(parsed), 'sandbox; upgrade-insecure-requests');
  });

  test(label + ': buildCsp rejects CRLF and semicolon injection in directives', () => {
    for (const directive of ['script-src\r\nX-Evil: 1', 'script-src;base-uri', 'img\n-src']) {
      throwsCode(() => buildCsp({ [directive]: ["'self'"] }), CODE.CSP_DIRECTIVE, label + ' directive ' + JSON.stringify(directive));
    }
  });

  test(label + ': buildCsp rejects CRLF and semicolon injection in sources', () => {
    for (const source of ["'self';base-uri *", "https://a.example\r\nX-Evil: 1", "https://x\u0000y"]) {
      const expected = source.includes('\r') || source.includes('\n') || source.includes('\u0000') ? CODE.CRLF : CODE.CSP_SOURCE;
      throwsCode(() => buildCsp({ 'script-src': [source] }), expected, label + ' source ' + JSON.stringify(source));
    }
    throwsCode(() => buildCsp("default-src 'self'; script-src 'self'\r\nX-Evil: 1"), CODE.CRLF, label + ' header CRLF');
    throwsCode(() => buildCsp({ 'script-src': ["'self'č"] }), CODE.HEADER_VALUE, label + ' latin-1 truncation');
    throwsCode(() => parseCsp("default-src 'self'ĊX-Evil: 1"), CODE.HEADER_VALUE, label + ' parsed latin-1 truncation');
  });

  test(label + ': buildCsp rejects non-ASCII sources', () => {
    for (const source of ['https://é.example', 'é.example', 'https://example.com/é']) {
      throwsCode(() => buildCsp({ 'script-src': [source] }), CODE.CSP_SOURCE, label + ' non-ASCII source ' + JSON.stringify(source));
    }
    assert.equal(buildCsp({ 'script-src': ['https://xn--9ca.example'] }), 'script-src https://xn--9ca.example');
    throwsCode(() => buildCsp("default-src 'self'; script-src https://é.example"), CODE.CSP_SOURCE, label + ' string policy non-ASCII directive');
    throwsCode(() => buildCsp(["default-src 'self'; script-src https://é.example"]), CODE.CSP_SOURCE, label + ' array string policy non-ASCII directive');
    throwsCode(() => auditCsp(["default-src 'self'; script-src https://é.example"]), CODE.CSP_SOURCE, label + ' audit array string policy non-ASCII directive');
  });

  test(label + ': buildCsp rejects comma injection in sources', () => {
    throwsCode(() => buildCsp({ 'script-src': ['https://a.example, https://evil.example'] }), CODE.CSP_SOURCE);
  });

  test(label + ": buildCsp rejects 'none' combined with other sources", () => {
    throwsCode(() => buildCsp({ 'script-src': ["'none'", "'self'"] }), CODE.CSP_SOURCE);
  });

  test(label + ': buildCsp rejects non-string sources', () => {
    throwsCode(() => buildCsp({ 'script-src': [42] }), CODE.CSP_SOURCE);
  });

  test(label + ': buildCsp rejects values on boolean directives', () => {
    throwsCode(() => buildCsp({ 'upgrade-insecure-requests': ['https://x'] }), CODE.CSP_SOURCE);
  });

  test(label + ': buildCsp nonce option produces strict-dynamic policy', () => {
    const header = buildCsp({}, { preset: 'strict', nonces: 'abcdefgh1234' });
    assert.match(header, /script-src .*'nonce-abcdefgh1234'/);
    assert.match(header, /script-src .*'strict-dynamic'/);
    assert.match(header, /style-src .*'nonce-abcdefgh1234'/);
    assert.doesNotMatch(header, /script-src 'none'/);
  });

  test(label + ': buildCsp hash option produces strict-dynamic policy', () => {
    const header = buildCsp({}, { hashes: { algorithm: 'sha256', value: 'YWJjZA==' } });
    assert.match(header, /'sha256-YWJjZA=='/);
    assert.match(header, /'strict-dynamic'/);
  });

  test(label + ': buildCsp rejects malformed hashes and nonces', () => {
    throwsCode(() => buildCsp({}, { nonces: 'short' }), CODE.INVALID_INPUT);
    throwsCode(() => buildCsp({}, { nonces: 'has;evil' }), CODE.INVALID_INPUT);
    throwsCode(() => buildCsp({}, { hashes: "'md5-abc'" }), CODE.CSP_SOURCE);
    throwsCode(() => buildCsp({}, { hashes: { algorithm: 'md5', value: 'abc' } }), CODE.CSP_SOURCE);
  });

  test(label + ': buildCsp accepts base64url hash values', () => {
    assert.match(buildCsp({}, { hashes: { algorithm: 'sha256', value: 'YWJjZA-_' } }), /'sha256-YWJjZA-_'/);
  });

  test(label + ': parseCsp keeps only the first repeated directive and normalizes casing', () => {
    const parsed = parseCsp("Default-Src 'self'; IMG-SRC data: https://a.example; img-src blob:");
    assert.deepEqual(parsed['default-src'], ["'self'"]);
    assert.deepEqual(parsed['img-src'], ['data:', 'https://a.example']);
  });

  test(label + ': parseCsp rejects injection', () => {
    throwsCode(() => parseCsp("default-src 'self'\r\nX-Evil: 1"), CODE.CRLF);
  });

  test(label + ': auditCsp accepts a strict policy', () => {
    const result = auditCsp(STRICT_CSP);
    assert.equal(result.ok, true);
    assert.equal(result.score, 100);
    assert.deepEqual(result.findings, []);
  });

  test(label + ': auditCsp flags unsafe-inline', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'unsafe-inline'");
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_INLINE' && f.severity === 'critical'));
    assert.equal(result.ok, false);
  });

  test(label + ': auditCsp flags unsafe-eval', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'unsafe-eval'");
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'));
  });

  test(label + ': auditCsp flags wildcard script-src', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src *");
    assert.ok(result.findings.some((f) => f.id === 'WILDCARD_SCRIPT_SRC'));
  });

  test(label + ': auditCsp does not let script-src-elem hide a default-src wildcard', () => {
    const result = auditCsp("default-src *; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src-elem 'self'");
    assert.equal(result.ok, false);
    assert.ok(result.findings.some((f) => f.id === 'WILDCARD_SCRIPT_SRC' && f.severity === 'critical'));
    const explicit = auditCsp("default-src *; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; script-src-elem 'self'; script-src-attr 'self'");
    assert.equal(explicit.findings.some((f) => f.id === 'WILDCARD_SCRIPT_SRC'), false);
  });

  test(label + ': auditCsp flags missing object-src none', () => {
    const missing = auditCsp("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'none'");
    assert.ok(missing.findings.some((f) => f.id === 'MISSING_OBJECT_SRC_NONE'));
    const weak = auditCsp("default-src 'none'; object-src 'self'; base-uri 'none'; frame-ancestors 'none'; script-src 'none'");
    assert.ok(weak.findings.some((f) => f.id === 'MISSING_OBJECT_SRC_NONE'));
  });

  test(label + ': auditCsp flags missing base-uri', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'none'");
    assert.ok(result.findings.some((f) => f.id === 'MISSING_BASE_URI'));
  });

  test(label + ': auditCsp flags missing frame-ancestors', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; script-src 'none'");
    assert.ok(result.findings.some((f) => f.id === 'MISSING_FRAME_ANCESTORS'));
  });

  test(label + ': auditCsp flags data: scripts and SHA-1', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src data: 'sha1-abc'");
    assert.ok(result.findings.some((f) => f.id === 'DATA_URI_SCRIPT'));
    assert.ok(result.findings.some((f) => f.id === 'WEAK_HASH_ALGORITHM'));
  });

  test(label + ': auditCsp treats nonce policy as mitigating unsafe-inline', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-abcdefgh' 'unsafe-inline'");
    const finding = result.findings.find((f) => f.id === 'UNSAFE_INLINE');
    assert.equal(finding.severity, 'warning');
  });

  test(label + ': auditCsp does not union inline mitigations across script surfaces', () => {
    const base = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
    const elemOpen = auditCsp(base + "; script-src-elem 'unsafe-inline'; script-src-attr 'nonce-abc'");
    const elemFinding = elemOpen.findings.find((f) => f.id === 'UNSAFE_INLINE');
    assert.equal(elemFinding.severity, 'critical');
    assert.equal(elemOpen.ok, false);
    const attrOpen = auditCsp(base + "; script-src-elem 'nonce-abc'; script-src-attr 'unsafe-inline'");
    const attrFinding = attrOpen.findings.find((f) => f.id === 'UNSAFE_INLINE');
    assert.equal(attrFinding.severity, 'critical');
    assert.equal(attrOpen.ok, false);
    const sameSurface = auditCsp(base + "; script-src-elem 'nonce-abc' 'unsafe-inline'; script-src-attr 'nonce-abc'");
    assert.equal(sameSurface.findings.find((f) => f.id === 'UNSAFE_INLINE').severity, 'warning');
  });

  test(label + ': auditCsp ignores a nonce in a duplicate directive occurrence', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'unsafe-inline'; script-src 'nonce-abcdefgh1234'");
    assert.deepEqual(result.directives['script-src'], ["'unsafe-inline'"]);
    const finding = result.findings.find((f) => f.id === 'UNSAFE_INLINE');
    assert.equal(finding.severity, 'critical');
    assert.equal(result.ok, false);
  });

  test(label + ': auditCsp matches unsafe keywords case-insensitively', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'UNSAFE-INLINE' 'UNSAFE-EVAL'");
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_INLINE' && f.severity === 'critical'));
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'));
    const strictDynamic = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'UNSAFE-INLINE' 'STRICT-DYNAMIC'");
    assert.equal(strictDynamic.findings.find((f) => f.id === 'UNSAFE_INLINE').severity, 'warning');
  });

  test(label + ': auditCsp does not treat malformed nonce or hash prefixes as inline mitigations', () => {
    const base = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src ";
    for (const malformed of ["'nonce-'", "'nonce-abc", "'sha256-'", "'sha384-abc"]) {
      const result = auditCsp(base + malformed + " 'unsafe-inline'");
      const finding = result.findings.find((f) => f.id === 'UNSAFE_INLINE');
      assert.equal(finding.severity, 'critical', malformed);
    }
  });

  test(label + ': auditCsp keeps unsafe-hashes from suppressing unsafe-inline', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'unsafe-inline' 'unsafe-hashes'");
    assert.equal(result.findings.find((f) => f.id === 'UNSAFE_INLINE').severity, 'critical');
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_HASHES'));
  });

  test(label + ': auditCsp treats a present empty script-src as blocking fallback', () => {
    const result = auditCsp("default-src 'unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src;");
    assert.equal(result.findings.some((f) => f.id === 'UNSAFE_EVAL'), false);
  });

  test(label + ': auditCsp treats an empty effective script directive as present', () => {
    const emptyScript = auditCsp("default-src 'none'; script-src ; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    assert.equal(emptyScript.ok, true);
    assert.equal(emptyScript.findings.some((f) => f.id === 'MISSING_SCRIPT_SRC'), false);

    const emptyDefault = auditCsp("default-src ; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    assert.equal(emptyDefault.ok, true);
    assert.equal(emptyDefault.findings.some((f) => f.id === 'MISSING_DEFAULT_SRC'), false);
    assert.equal(emptyDefault.findings.some((f) => f.id === 'MISSING_SCRIPT_SRC'), false);

    const missing = auditCsp("object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    assert.equal(missing.ok, false);
    assert.ok(missing.findings.some((f) => f.id === 'MISSING_SCRIPT_SRC' && f.severity === 'critical'));
  });

  test(label + ': auditCsp treats explicitly empty deny directives as present', () => {
    const result = auditCsp("default-src ; script-src ; object-src ; base-uri ; frame-ancestors ; form-action ");
    assert.deepEqual(result.directives['default-src'], []);
    assert.deepEqual(result.directives['script-src'], []);
    assert.deepEqual(result.directives['object-src'], []);
    assert.deepEqual(result.directives['base-uri'], []);
    assert.deepEqual(result.directives['frame-ancestors'], []);
    assert.deepEqual(result.directives['form-action'], []);
    assert.deepEqual(result.findings, []);
    assert.equal(result.ok, true);
  });

  test(label + ': auditCsp aligns mitigated script-src-attr inline severity', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src-attr 'unsafe-inline' 'nonce-abcdefgh1234'");
    const finding = result.findings.find((f) => f.id === 'UNSAFE_SCRIPT_SRC_ATTR');
    assert.equal(finding.severity, 'warning');
    assert.equal(result.findings.some((f) => f.id === 'UNSAFE_SCRIPT_SRC_ATTR' && f.severity === 'critical'), false);
  });

  test(label + ': auditCsp matches bare scheme tokens case-insensitively', () => {
    const result = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src HTTPS:");
    assert.ok(result.findings.some((f) => f.id === 'SCHEME_WILDCARD_SCRIPT_SRC' && f.severity === 'critical'));
  });

  test(label + ': auditCsp evaluates eval permission through script-src fallback only', () => {
    const base = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src-elem 'self'; script-src-attr 'self'";
    for (const token of ["'unsafe-eval'", "'wasm-unsafe-eval'"]) {
      const fallback = auditCsp('default-src ' + token + '; ' + base);
      assert.ok(fallback.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'), token + ' fallback');
    }
    const strictScript = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; script-src-elem 'unsafe-eval'; script-src-attr 'wasm-unsafe-eval'");
    assert.equal(strictScript.findings.some((f) => f.id === 'UNSAFE_EVAL'), false);
    const openScript = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'wasm-unsafe-eval'; script-src-elem 'self'; script-src-attr 'self'");
    assert.ok(openScript.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'));
  });

  test(label + ': auditCsp audits an object policy', () => {
    const result = auditCsp(buildCsp({ preset: 'strict' }, { nonces: 'abcdefgh1234' }));
    assert.equal(result.ok, true);
  });

  test(label + ': auditCsp accepts boolean and string directive values', () => {
    const base = { 'object-src': "'none'", 'base-uri': "'none'", 'frame-ancestors': "'none'", 'form-action': "'self'" };
    const bool = auditCsp({ ...base, 'default-src': "'none'", 'script-src': "'self'", 'upgrade-insecure-requests': true });
    assert.equal(bool.ok, true);
    assert.deepEqual(bool.directives['upgrade-insecure-requests'], []);
    const stringTrue = auditCsp({ ...base, 'default-src': "'none'", 'script-src': "'self'", 'upgrade-insecure-requests': 'true' });
    assert.deepEqual(stringTrue.directives['upgrade-insecure-requests'], []);
    const stringValue = auditCsp({ ...base, 'default-src': "'none'", 'script-src': "'self' 'unsafe-eval'" });
    assert.ok(stringValue.findings.some((f) => f.id === 'UNSAFE_EVAL'));
  });

  test(label + ': auditCsp flags bare scheme sources and script-src-attr', () => {
    const scheme = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src https:");
    assert.ok(scheme.findings.some((f) => f.id === 'SCHEME_WILDCARD_SCRIPT_SRC' && f.severity === 'critical'));
    const attr = auditCsp("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; script-src-attr 'unsafe-inline'");
    assert.ok(attr.findings.some((f) => f.id === 'UNSAFE_SCRIPT_SRC_ATTR' && f.severity === 'critical'));
    const frames = auditCsp("default-src 'none'; object-src 'none'; base-uri https:; frame-ancestors https:; form-action https:; script-src 'self'");
    const ids = frames.findings.map((f) => f.id);
    for (const id of ['UNSAFE_BASE_URI', 'WILDCARD_FRAME_ANCESTORS', 'WEAK_FORM_ACTION']) {
      assert.ok(ids.includes(id), 'missing ' + id);
    }
  });

  test(label + ': auditCsp score is clamped between 0 and 100', () => {
    const result = auditCsp("default-src *; object-src *; base-uri *; frame-ancestors *; script-src * 'unsafe-eval' 'unsafe-inline' data:");
    assert.equal(result.score >= 0, true);
    assert.equal(result.ok, false);
  });

  test(label + ': generateNonce returns unique base64 values', () => {
    const a = generateNonce();
    const b = generateNonce();
    assert.notEqual(a, b);
    assert.match(a, /^[A-Za-z0-9+/]{22}$/);
    assert.equal(api.buildCsp({}, { nonces: a }).includes("'nonce-" + a + "'"), true);
  });

  test(label + ': generateNonce validates size', () => {
    for (const bad of [0, 4, 65, 1.5, '16', null]) {
      throwsCode(() => generateNonce(bad), CODE.INVALID_INPUT, label + ' size ' + String(bad));
    }
    assert.equal(generateNonce(8).length, 11);
    assert.equal(generateNonce(32).length, 43);
  });

  test(label + ': auditCsp ignores non-ASCII directives instead of blocking fallback', () => {
    const suffix = "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
    for (const directive of ["script-src 'self'\u00e9", "script-src\u00a0'self'"]) {
      const result = auditCsp("default-src 'unsafe-eval'; " + directive + suffix);
      assert.equal(result.directives['script-src'], undefined, directive);
      assert.ok(result.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'), directive);
    }
  });

  test(label + ': auditCsp does not treat undecodable or wrong-length hashes as inline mitigations', () => {
    const base = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src ";
    const validSha256 = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    for (const token of ["'sha256-a'", "'sha256-YQ=='", "'sha256-" + validSha256.slice(0, -2) + "='"]) {
      const result = auditCsp(base + token + " 'unsafe-inline'");
      const finding = result.findings.find((f) => f.id === 'UNSAFE_INLINE');
      assert.equal(finding.severity, 'critical', token);
    }
  });

  test(label + ': auditCsp matches nonce and hash prefixes with ASCII case-insensitivity', () => {
    const base = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src ";
    const validSha256 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ=';
    const validSha256Url = '-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s=';
    for (const token of ["'NONCE-abcdefgh'", "'SHA256-" + validSha256 + "'", "'sha256-" + validSha256Url + "'"]) {
      const result = auditCsp(base + token + " 'unsafe-inline'");
      const finding = result.findings.find((f) => f.id === 'UNSAFE_INLINE');
      assert.equal(finding.severity, 'warning', token);
    }
  });

  test(label + ': auditCsp object policy ignores non-ASCII content instead of blocking fallback', () => {
    const result = auditCsp({
      'default-src': ["'unsafe-eval'"],
      'object-src': ["'none'"],
      'base-uri': ["'none'"],
      'frame-ancestors': ["'none'"],
      'form-action': ["'self'"],
      'script-src': ["'self'\u00e9"]
    });
    assert.equal(result.directives['script-src'], undefined);
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'));
  });

  test(label + ': auditCsp object policy splits array entries on ASCII whitespace', () => {
    const result = auditCsp({
      'default-src': ["'none'"],
      'object-src': ["'none'"],
      'base-uri': ["'none'"],
      'frame-ancestors': ["'none'"],
      'form-action': ["'self'"],
      'script-src': ["'self' 'unsafe-eval'"]
    });
    assert.deepEqual(result.directives['script-src'], ["'self'", "'unsafe-eval'"]);
    assert.ok(result.findings.some((f) => f.id === 'UNSAFE_EVAL' && f.severity === 'critical'));
  });

  test(label + ": buildCsp rejects uppercase NONE combined with other sources", () => {
    throwsCode(() => buildCsp({ 'script-src': ["'NONE'", "'self'"] }), CODE.CSP_SOURCE);
  });

  test(label + ': buildCsp assembles uppercase NONE as none when crypto sources are added', () => {
    const header = buildCsp({ 'script-src': ["'NONE'"] }, { nonces: 'abcdefgh1234' });
    assert.equal(header.includes("'NONE'"), false);
    assert.equal(header.includes("'nonce-abcdefgh1234'"), true);
  });

  test(label + ': buildCsp accepts uppercase hash prefixes and preserves payload case', () => {
    for (const hash of [
      { algorithm: 'SHA256', value: 'AbCdEfGh-_' },
      "'SHA256-AbCdEfGh-_'"
    ]) {
      const header = buildCsp({}, { hashes: hash });
      assert.equal(header.includes("'SHA256-AbCdEfGh-_'"), true);
    }
  });

  test(label + ': auditCsp plain object false and empty child directives cannot mask script-src fallback', () => {
    const policy = {
      'script-src': ["'unsafe-inline'"],
      'script-src-elem': false,
      'script-src-attr': []
    };
    const result = auditCsp(policy);
    const built = auditCsp(buildCsp(policy));
    assert.equal(result.ok, false);
    assert.equal(result.directives['script-src-elem'], undefined);
    assert.deepEqual(result.directives['script-src-attr'], []);
    assert.deepEqual(result.directives, built.directives);
    assert.equal(result.findings.find((f) => f.id === 'UNSAFE_INLINE').severity, 'critical');
  });

  test(label + ': auditCsp plain object case aliases use builder last-wins replacement', () => {
    const policy = {
      'script-src': ["'none'"],
      'Script-Src': ["'unsafe-inline'"]
    };
    const result = auditCsp(policy);
    const built = auditCsp(buildCsp(policy));
    assert.deepEqual(result.directives['script-src'], ["'unsafe-inline'"]);
    assert.deepEqual(result.directives, built.directives);
    assert.equal(result.findings.find((f) => f.id === 'UNSAFE_INLINE').severity, 'critical');
  });

  test(label + ': auditCsp serialized empty child directives still suppress script-src fallback', () => {
    const result = auditCsp("script-src 'unsafe-inline'; script-src-elem ; script-src-attr ");
    assert.deepEqual(result.directives['script-src-elem'], []);
    assert.deepEqual(result.directives['script-src-attr'], []);
    assert.equal(result.findings.some((f) => f.id === 'UNSAFE_INLINE'), false);
  });

  test(label + ': auditCsp plain object long source string stays iterative', () => {
    const tokens = new Array(150000).fill('https://a.example');
    tokens[tokens.length - 1] = "'unsafe-inline'";
    const result = auditCsp({ 'script-src': [tokens.join(' ')] });
    assert.equal(result.directives['script-src'].length, 150000);
    assert.equal(result.findings.find((f) => f.id === 'UNSAFE_INLINE').severity, 'critical');
  });

  test(label + ': auditCsp recognizes object-src NONE with ASCII case-insensitivity', () => {
    const result = auditCsp("default-src 'none'; object-src 'NONE'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'none'");
    assert.equal(result.findings.some((f) => f.id === 'MISSING_OBJECT_SRC_NONE'), false);
  });

  test(label + ': buildCsp keeps a preset directive when an override is undefined or null', () => {
    const header = buildCsp({ preset: 'strict', 'frame-ancestors': undefined, 'form-action': null });
    assert.equal(header, buildCsp({ preset: 'strict' }));
    assert.doesNotMatch(buildCsp({ preset: 'strict', 'frame-ancestors': false }), /frame-ancestors/);
  });

  test(label + ': buildCsp keeps an empty source list as a directive that allows nothing', () => {
    assert.match(buildCsp({ preset: 'strict', 'frame-ancestors': [] }), /; frame-ancestors;/);
    assert.equal(buildCsp('default-src *; object-src; sandbox'), 'default-src *; object-src; sandbox');
    assert.equal(buildCsp({ sandbox: [] }), 'sandbox');
  });

  test(label + ': a header with two policies is refused instead of read as one', () => {
    const both = "default-src 'none', script-src 'self'";
    throwsCode(() => parseCsp(both), CODE.CSP_SOURCE);
    throwsCode(() => auditCsp(both), CODE.CSP_SOURCE);
  });

  test(label + ': auditCsp flags every host source that is only a wildcard', () => {
    const base = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src ";
    for (const source of ['*', 'https://*', '*:*', '*:443', 'https://*:443', 'https://*/js/']) {
      const finding = auditCsp(base + source).findings.find((f) => f.id === 'WILDCARD_SCRIPT_SRC');
      assert.equal(finding && finding.severity, 'critical', source);
    }
    assert.deepEqual(auditCsp(base + 'https://*.example.com *.cdn.example').findings, []);
  });

  test(label + ": auditCsp treats sources that 'strict-dynamic' switches off as a warning", () => {
    const base = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src ";
    const result = auditCsp(base + "'nonce-abcdefgh1234' 'strict-dynamic' 'unsafe-inline' https:");
    assert.equal(result.ok, true);
    assert.equal(result.findings.find((f) => f.id === 'SCHEME_WILDCARD_SCRIPT_SRC').severity, 'warning');
    assert.equal(auditCsp(base + "'nonce-abcdefgh1234' https:").ok, false);
    assert.equal(auditCsp(base + "'nonce-abcdefgh1234' 'strict-dynamic' https:; script-src-elem https:").ok, false);
  });

  test(label + ': auditCsp flags a weak default-src', () => {
    const rest = "; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
    for (const source of ['*', 'https:', 'https://*']) {
      assert.deepEqual(auditCsp('default-src ' + source + rest).findings.map((f) => f.id), ['WEAK_DEFAULT_SRC'], source);
    }
    assert.deepEqual(auditCsp("default-src 'self'" + rest).findings, []);
  });
}

test('CSP audit detects all required unsafe families', () => {
  const weak = "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' * http://cdn.example; object-src 'self'";
  const result = esm.auditCsp(weak);
  const ids = result.findings.map((f) => f.id);
  for (const id of ['UNSAFE_INLINE', 'UNSAFE_EVAL', 'WILDCARD_SCRIPT_SRC', 'MISSING_OBJECT_SRC_NONE', 'MISSING_BASE_URI', 'MISSING_FRAME_ANCESTORS']) {
    assert.ok(ids.includes(id), 'missing finding ' + id);
  }
});

test('CSP parsing handles a long internal whitespace run quickly', () => {
  const header = 'default-src' + ' '.repeat(50000) + "'self'";
  const started = performance.now();
  const parsed = esm.parseCsp(header);
  const elapsed = performance.now() - started;
  assert.deepEqual(parsed['default-src'], ["'self'"]);
  assert.ok(elapsed < 1000, `parse took ${elapsed.toFixed(0)} ms`);
});
