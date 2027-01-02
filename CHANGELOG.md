# Changelog

## 1.2.0

### Added

- `csp.reportOnlyPolicy` in `buildSecurityHeaders`: a second policy goes out as `Content-Security-Policy-Report-Only` while the active one stays in `Content-Security-Policy`, so a stricter policy can be measured before it is enforced.

### Fixed

- `buildCsp` rejects non-ASCII source expressions in object, string and array policies at the start instead of silently dropping a string directive. Use punycode for an internationalized host name and percent-encoding for a non-ASCII path.
- `auditCsp` with an array policy containing non-ASCII source text now throws the same construction error instead of auditing after silent loss.
- The Node.js 18 Web Crypto fallback is selected through package runtime conditions, so bundled Node entries keep the fallback while Edge entries use Web Crypto and never receive a Node-only helper. A runtime with no secure random source still fails clearly.
- A policy given as text can hold `upgrade-insecure-requests` and `block-all-mixed-content`. It was refused, also when the text came from `buildCsp` itself.
- `buildCsp` takes what `parseCsp` returns for `upgrade-insecure-requests` and `block-all-mixed-content`. It refused the empty list, so such a policy could not be read and written again.
- Type declarations now follow the ESM and CommonJS entry points, including the narrow subpath modules.
