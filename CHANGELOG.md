# Changelog

## 1.2.0 (2026-12-30)

### Added

- `csp.reportOnlyPolicy` in `buildSecurityHeaders`: a second policy goes out as `Content-Security-Policy-Report-Only` while the active one stays in `Content-Security-Policy`, so a stricter policy can be measured before it is enforced.

### Fixed

- The Web Crypto path no longer exposes a statically resolvable `node:crypto` import to Edge bundlers. Node.js 18 still falls back to Node Web Crypto when `globalThis.crypto` is absent, and a runtime with no secure random source still fails clearly.
- A policy given as text can hold `upgrade-insecure-requests` and `block-all-mixed-content`. It was refused, also when the text came from `buildCsp` itself.
- Type declarations now follow the ESM and CommonJS entry points, including the narrow subpath modules.
