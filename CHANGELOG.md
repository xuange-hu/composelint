# Changelog

## 0.2.0 — 2026-12-14

**A repository with history can turn the gate on today.**

- `--write-baseline` records every current finding; `--baseline` reports only
  what is new. Fingerprints are rule + file + message, without the line number,
  so reformatting a compose file does not resurrect the whole baseline.
- The suppressed count appears in the text summary and as `suppressed` in JSON,
  so an accepted finding stays visible as a number instead of disappearing.
- Accuracy pass after scanning real files (`docs/REAL-SCAN.md`): `/etc/localtime`,
  `/etc/hosts`, `/etc/resolv.conf` and friends are no longer reported as host
  secrets, and the missing-`user:` note now describes what it actually means.
- 44 tests (was 37).

## 0.1.0 — 2026-12-13

First release: fifteen rules, hand-written YAML subset reader with line numbers,
text/json/sarif output, `--fail-on` exit codes, composite GitHub Action.
