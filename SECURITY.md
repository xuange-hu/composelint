# Security policy

`composelint` reads a YAML file and prints findings. It does not run containers,
does not call Docker, and makes no network requests. The realistic risk surface is
the parser: a compose file is untrusted input.

## Reporting

Open a private security advisory on this repository (`Security` → `Report a
vulnerability`) rather than a public issue.

Useful in a report:

- the smallest input that reproduces it
- whether it crashed, hung, or silently produced no findings
- whether `yamlite` accepted something it should have refused — the reader is
  designed to raise instead of guess, so a silent misparse is a bug, not a limit

## What counts

- A file that makes the reader hang or exhaust memory (deep nesting, huge flow
  sequences).
- A misparse that hides a finding: e.g. a `privileged: true` written in a form the
  reader accepts but does not see.
- A path that makes `scan` read outside the given directory.

## What does not

- A missing rule. Rules are added with a real failure mode, a test, and a line in
  [docs/rules.md](docs/rules.md) — see the roadmap issues.
- Findings on `tests/fixtures/`. Those files are broken on purpose, and one of
  them is broken on purpose in every way this tool can name.

## Supported versions

The latest release on `main`.
