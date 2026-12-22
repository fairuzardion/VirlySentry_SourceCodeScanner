# Changelog

## [1.1.0] - 2026-12-22
### Added
- Go analyzer (`virlysentry/gosentry`, Go AST + taint tracking). Built automatically when `go` is installed.
- Python AST + taint tracking, replacing the regex injection rules for `.py`.
- Rule `confidence` field, `--min-confidence` option, `SECRET-004` hardcoded password rule, unit tests.

### Fixed
- False positives: matches in comments/strings and placeholder secrets are ignored; noisy heuristic rules are low confidence (hidden by default).
- HTML report did not escape scanned code (XSS in the report).
- `.env` files and `.github/` were never scanned; duplicate MEMSAFE-CPP rule IDs.
- Dead-code detector no longer reports decorated, overriding, `test_`/`visit_` or string-referenced functions.

## [1.0.0] - 2026-07-14
### Added
- Initial release of VirlySentry.
- YAML-driven rule engine covering OWASP Top 10 categories (SQLi, XSS/SSTI, LFI/RFI, SSRF, Command Injection, Insecure Deserialization, XXE, Weak Crypto/Hardcoded Secrets, Security Misconfiguration, Broken Access Control, Vulnerable Components).
- AST-based dead code detector for unused Python functions/methods.
- Console, JSON, and HTML report formats.
- CLI commands: `scan`, `rules`, `init`.
- Inline suppression marker `virlysentry:ignore`.
- CI/CD severity gating via `--fail-on`.
- Example GitHub Actions workflow.
