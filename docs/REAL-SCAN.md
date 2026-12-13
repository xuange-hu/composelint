# Real scans

A scanner that only reads its own fixtures proves nothing. These are compose
files from projects people actually deploy, fetched on 2026-12-14, scanned with
`composelint 0.1.0`, every finding shown with its line number so it can be
checked against the upstream file.

| File | Services | Findings | Errors |
| --- | --- | --- | --- |
| `docker/awesome-compose` · `nextcloud-redis-mariadb/compose.yaml` | 3 | 15 | 3 |
| `nextcloud/docker` · `with-nginx-proxy/mariadb/fpm/compose.yaml` | 5 | 31 | 2 |
| `immich-app/immich` · `docker/docker-compose.yml` | 5 | 12 | 0 |
| `docker/awesome-compose` · `react-express-mongodb/compose.yaml` | 3 | 12 | 0 |

No file produced a `CMP001` (privileged), `CMP003` (host root), `CMP004`
(host network) or `CMP006` (dangerous capability). That is the result the tool
should have: mainstream stacks that are trying to be installable do not do those
things, and a scanner that finds them everywhere is finding noise.

## What it did find

**Three plaintext passwords in Docker's own sample**, in
`awesome-compose/nextcloud-redis-mariadb/compose.yaml`:

```text
17  E  CMP009  `MYSQL_PASSWORD` holds a literal secret in the compose file  [nc]
37  E  CMP009  `MYSQL_ROOT_PASSWORD` holds a literal secret in the compose file  [db]
38  E  CMP009  `MYSQL_PASSWORD` holds a literal secret in the compose file  [db]
```

True positives, and the most useful kind: a sample file is a file people copy
into production on a Friday. The values land in `docker inspect`, in
`/proc/<pid>/environ` and in git history. The fix is a `secrets:` block or an
env file that is ignored.

**Two runtime-socket mounts in Nextcloud's nginx-proxy example**, lines 87 and
103 of `nextcloud/docker/.examples/.../fpm/compose.yaml` — `proxy` and
`letsencrypt-companion` both mount `/var/run/docker.sock`. This is a real
trade-off rather than a mistake: the companion has to watch container events to
issue certificates. It is still the sharpest edge in the file, and the report
says so instead of guessing at intent.

**One note cluster that is worth reading.** `immich` scores 12 findings and 0
errors: no `no-new-privileges`, no `read_only`, no explicit `user:`. Those are
notes, not findings about a specific bug — they say "the boundary is thinner than
it looks", which is exactly what a maintainer would want to hear once and then
accept deliberately.

## A false positive this exercise produced, and the fix

The first run flagged `immich` at line 22:

```text
22  W  CMP011  host path `/etc/localtime` is mounted read-only; a compromised process can read host secrets
```

`/etc/localtime:/etc/localtime:ro` is not a secret; it is how a container agrees
with the host about what time it is. `composelint` now exempts the standard
single-file mounts — `localtime`, `timezone`, `hosts`, `hostname`,
`resolv.conf` — and there is a test
(`tests/test_rules.py::StandarDMounts`) that keeps them exempt while still
flagging the socket in the same file.

That is the whole argument for scanning real files in public: the fixture in
`tests/fixtures` would never have produced that line.

## Reproduce

```bash
curl -sSL https://raw.githubusercontent.com/docker/awesome-compose/master/nextcloud-redis-mariadb/compose.yaml -o nc.yml
composelint scan nc.yml --fail-on none
```

Upstream files change; the line numbers above are from the commits fetched on
2026-12-14. If a number has moved, the finding has not.