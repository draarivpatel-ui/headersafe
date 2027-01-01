# Changelog

## 1.2.0

### Added

- `csp.reportOnlyPolicy` in `buildSecurityHeaders`: a second policy goes out as `Content-Security-Policy-Report-Only` while the active one stays in `Content-Security-Policy`, so a stricter policy can be measured before it is enforced.

### Fixed

- The Node.js 18 Web Crypto fallback is selected through package runtime conditions, so bundled Node entries keep the fallback while Edge entries use Web Crypto and never receive a Node-only helper. A runtime with no secure random source still fails clearly.
- A policy given as text can hold `upgrade-insecure-requests` and `block-all-mixed-content`. It was refused, also when the text came from `buildCsp` itself.
- Type declarations now follow the ESM and CommonJS entry points, including the narrow subpath modules.
