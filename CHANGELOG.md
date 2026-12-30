# Changelog

## Unreleased

### Added

- `csp.reportOnlyPolicy` in `buildSecurityHeaders`: a second policy goes out as `Content-Security-Policy-Report-Only` while the active one stays in `Content-Security-Policy`, so a stricter policy can be measured before it is enforced.

### Fixed

- A policy given as text can hold `upgrade-insecure-requests` and `block-all-mixed-content`. It was refused, also when the text came from `buildCsp` itself.

## 1.1.2 (2026-12-30)

### Fixed

- Type declarations now follow the ESM and CommonJS entry points, including the narrow subpath modules.
