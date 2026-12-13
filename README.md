# composelint

[![ci](https://github.com/xuange-hu/composelint/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/composelint/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776ab)](pyproject.toml)
[![dependencies](https://img.shields.io/badge/dependencies-0-2ea44f)](pyproject.toml)
[![rules](https://img.shields.io/badge/rules-15-8a2be2)](docs/rules.md)


**A compose file is where container isolation ends.** One line — `privileged: true`,
a mounted socket, a bind-mounted `/etc` — turns "a container" into "a process on
the host with extra steps". `composelint` reads the file and tells you which lines
do that, with the line number and what an attacker gains.

Zero dependencies, one file to read, deterministic output, SARIF for GitHub code
scanning.

```console
$ composelint scan .
composelint 0.2.0 · 1 files · 21 findings
tests/fixtures/docker-compose.yml
     4  W  CMP008  image `ghcr.io/acme/api` is not pinned to a version; the bytes you reviewed are not the bytes that will run next week.  [api]
     4  N  CMP012  no `user:` — the container runs as whatever the image defaults to, which is root for most public images.  [api]
     5  E  CMP001  `privileged: true` gives the container every capability and every host device; escaping it is one `mount` away.  [api]
     6  W  CMP004  `network_mode: host` removes network isolation: the container can reach every loopback-only service on the host.  [api]
     9  E  CMP006  `cap_add: SYS_ADMIN` is close to `privileged` — it grants full control.  [api]
    14  E  CMP002  the host runtime socket is mounted (/var/run/docker.sock); whoever controls this container controls the host daemon.  [api]
    15  E  CMP011  host path `/etc/letsencrypt` is mounted read-write; a compromised process can rewrite host config.  [api]
    16  E  CMP003  the host filesystem root is bind-mounted into the container.  [api]
    18  E  CMP009  `DB_PASSWORD` holds a literal secret in the compose file; it lands in image config, in `docker inspect`, and in the git history.  [api]
    22  W  CMP010  postgres is published on every interface (5432:5432); it is reachable from the LAN, not just the host.  [api]

21 findings (6 error, 9 warning, 6 note) · max error
```

## What it is not

It is **not** a schema validator. `docker compose config` already does that, and
`docker-compose-linter` does it with more patience than I have. The question here
is different: *if this container is compromised, what does it reach?* Ports,
socket, capabilities, mounts, secrets — the blast radius, not the grammar.

It also does **not** need Docker installed, and makes no network calls.

## Install

```bash
pip install git+https://github.com/xuange-hu/composelint
# or, without installing:
uvx --from git+https://github.com/xuange-hu/composelint composelint scan .
```

Python 3.10+. No dependencies.

## Use

```bash
composelint scan .                                  # every compose file under cwd
composelint scan deploy/docker-compose.prod.yml     # one file
composelint scan . --fail-on warning                # stricter gate
composelint scan . --format json                    # for scripts
composelint scan . --format sarif > composelint.sarif
composelint rules                                   # every rule, and why it exists
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `error`),
`2` usage or parse error.

### Adopting it on a repo that already has findings

```bash
composelint scan . --write-baseline .composelint-baseline.json --fail-on none
composelint scan . --baseline .composelint-baseline.json --fail-on error
```

The baseline holds rule + file + message per entry, not line numbers, so
reformatting the file keeps it valid. Commit it and review it like any other
file — an accepted finding with no reason next to it is one nobody will ever
remove.

### In GitHub Actions

The composite action in this repo wraps it, including the SARIF upload:

```yaml
- uses: xuange-hu/composelint@v0.1.0
  with:
    fail-on: error
    sarif: composelint.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: composelint.sarif
```

## It has been run on real files

[docs/REAL-SCAN.md](docs/REAL-SCAN.md) — four production compose files from
Docker, Nextcloud and Immich, with every finding and line number: three
plaintext passwords in Docker's own sample stack, two runtime-socket mounts in
Nextcloud's nginx-proxy example, and one false positive this exercise produced
(`/etc/localtime`) that is now a test.

## The rules

Fifteen, each one tied to a specific way containment fails. `composelint rules`
prints them with the fix; [docs/rules.md](docs/rules.md) shows a vulnerable
snippet for each.

| Rule | Level | What it catches |
| --- | --- | --- |
| `CMP001` | error | `privileged: true` |
| `CMP002` | error | `docker.sock` / `containerd.sock` mounted |
| `CMP003` | error | host `/` bind-mounted |
| `CMP004` | warning | `network_mode: host` |
| `CMP005` | warning | `pid: host`, `ipc: host` |
| `CMP006` | error | `SYS_ADMIN`, `ALL`, `NET_ADMIN`, `SYS_PTRACE` … |
| `CMP007` | warning | `no-new-privileges:true` missing |
| `CMP008` | warning | image not pinned (`latest` or no tag) |
| `CMP009` | error | literal credential in `environment:` |
| `CMP010` | warning | database port published on `0.0.0.0` |
| `CMP011` | error | `/etc`, `/var/run`, `~/.ssh` … bind-mounted writable |
| `CMP012` | warning | `user: root`, or no `user:` at all |
| `CMP013` | note | no `healthcheck` |
| `CMP014` | note | writable root filesystem |
| `CMP015` | warning | host device passed through |

Levels are defensible, not decorative: `error` means an attacker who gets code
execution in this container can leave it. `warning` means the boundary is thinner
than it looks. `note` is something a reviewer should consciously accept.

## How it reads your file

There is a hand-written YAML subset reader in
[`yamlite.py`](src/composelint/yamlite.py) — around 300 lines, no dependencies.
That is a deliberate trade: PyYAML would parse compose files correctly and then
throw away every line number, and a finding without a line number is a rumour.
The reader covers block mappings, block sequences, quoted and plain scalars, flow
sequences, block scalars and anchors; anything outside that surface raises an
error with a line number instead of guessing.

It refuses to misread. A tab-indented file, a stray dedent, an unsupported
construct: you get `line 12: expected 'key: value'` rather than a clean bill of
health on a file it did not understand.

## Limits, stated plainly

- `extends:` and `x-` anchor merges are not resolved. A service that inherits
  `privileged: true` from an anchor will not be flagged. The reader sees aliases
  as empty values on purpose — guessing what they expand to is how a scanner
  starts lying.
- Profiles are ignored: a service behind `profiles: [debug]` is scanned anyway.
  That is the safe direction to be wrong in, but it is wrong.
- Only the compose file is read. `.env` values interpolated into `environment:`
  are invisible to it — a `CMP009` finding may be a false positive if the value
  is a bare `${VAR}` reference (bare references are already exempted).
- Fifteen rules is a floor. `volumes: read_only`, `sysctls`, `ulimits` and
  `deploy.resources` are not audited yet.

## Roadmap

- [x] `--baseline` file, so a repo with pre-existing findings can gate on new ones
- [ ] resolve `extends:` and anchors, then re-scan (the honest version of the
      limitation above)
- [ ] `composelint explain CMP002` with the escape path written out
- [ ] `sysctls` / `ulimits` / `deploy` rules
- [ ] GitHub Action on the marketplace

## Part of a fleet

`composelint` is one auditor in a set that share a report format. [seclint](https://github.com/xuange-hu/seclint)
runs several of them in one command and marks the lines where independent engines
agree — the fastest way to find the finding you should read first.

## License

MIT — see [LICENSE](LICENSE).