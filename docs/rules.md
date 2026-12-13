# Rules

Each rule answers one question: what does this line let an attacker do that the
author did not intend? The snippet under each rule is the smallest file that
triggers it.

## CMP001 · error · privileged container

```yaml
services:
  api:
    image: acme/api:1.2
    privileged: true
```

`privileged` disables the capability bounding set, the device cgroup and the
AppArmor profile. One `mount /dev/sda1 /mnt` later the container has the host
filesystem. There is no partial version of this setting.

**Fix:** drop `privileged`, add back only the `cap_add` entries the service
proves it needs.

## CMP002 · error · runtime socket mounted

```yaml
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
```

The Docker socket is root on the host exposed as a file. A process with access to
it can start a container with `-v /:/host` and change anything. Read-only mount
does not help: the API is the risk, not the file contents.

**Fix:** remove the mount, or front it with a socket proxy that allowlists
endpoints.

## CMP003 · error · host root bind-mounted

```yaml
    volumes:
      - /:/host
```

Everything the host can read, the container can read; everything writable is
writable. This is usually a debugging leftover.

**Fix:** mount the one directory the service needs, `:ro` where possible.

## CMP004 · warning · host network namespace

```yaml
    network_mode: host
```

Port bindings stop applying, and every service listening on the host's loopback
becomes reachable — including the ones the firewall was never asked about.

**Fix:** bridge network plus explicit `ports:`.

## CMP005 · warning · host PID / IPC namespace

```yaml
    pid: host
    ipc: host
```

`pid: host` exposes host process IDs: signals, `/proc/<pid>/environ`, ptrace
where permissions allow. `ipc: host` shares memory segments with host processes.

**Fix:** remove unless the service is a debugging tool that requires it.

## CMP006 · error · capability that ends containment

```yaml
    cap_add:
      - SYS_ADMIN
      - NET_RAW
```

`SYS_ADMIN` is "almost root" — mounts, namespaces, cgroup control. `ALL` is all of
it. `NET_ADMIN` rewrites the host firewall when combined with `network_mode: host`.
`SYS_PTRACE` reads other processes' memory. Capabilities outside a known-safe list
are reported as notes instead of errors: they may be legitimate, but the next
reader deserves a comment saying why.

**Fix:** remove, or document the reason next to the line.

## CMP007 · warning · no-new-privileges missing

```yaml
    security_opt:
      - label:disable
```

Without `no-new-privileges:true`, a setuid binary in the image can raise
privileges after the process dropped them — `sudo` inside the container works
again.

**Fix:** `security_opt: [no-new-privileges:true]`.

## CMP008 · warning · image not pinned

```yaml
    image: acme/api:latest
```

`latest` means the bytes you reviewed and the bytes that run tonight are
different files. A digest (`image@sha256:…`) is the only pin that survives a
registry push.

**Fix:** a version tag, ideally with a digest.

## CMP009 · error · credential in plaintext environment

```yaml
    environment:
      DB_PASSWORD: Sup3rS3cretPassw0rd
```

The value appears in `docker inspect`, in `/proc/1/environ`, and in git history
forever. Placeholders (`${VAR}`, `changeme`, `your_…`) are exempt, because those
are the correct way to write it.

**Fix:** `secrets:` with a file, or an env file outside version control.

## CMP010 · warning · database port on every interface

```yaml
    ports:
      - "5432:5432"
```

A port with no host IP binds `0.0.0.0`. Postgres, Redis, Mongo and friends often
authenticate by network position, not by password strength.

**Fix:** `127.0.0.1:5432:5432`, or no `ports:` entry at all if only sibling
services need it.

## CMP011 · error · sensitive host path mounted

```yaml
    volumes:
      - /etc/letsencrypt:/certs
```

Writable mounts of `/etc`, `/root`, `/var/run`, `~/.ssh`, `/boot` turn a
file-write bug into host persistence. Read-only mounts are downgraded to warnings
— they still leak secrets.

**Fix:** narrow the path, add `:ro`, or copy the file in at build time.

## CMP012 · warning · runs as root

```yaml
    user: root
```

Explicit root, or no `user:` at all (most public images default to root). With a
bind mount in play, root in the container is root on the mounted files.

**Fix:** `user: "10001:10001"` plus a `chown` in the image.

## CMP013 · note · no healthcheck

```yaml
services:
  api:
    image: acme/api:1.2
```

A wedged process keeps its port and its name; without a healthcheck the
orchestrator cannot tell it from a healthy one.

**Fix:** a real endpoint or command check.

## CMP014 · note · writable root filesystem

```yaml
services:
  api:
    image: acme/api:1.2
```

With `read_only: true` plus a `tmpfs` for `/tmp`, a compromised process cannot
drop a payload on disk or edit its own entrypoint.

**Fix:** `read_only: true`, `tmpfs: [/tmp]`.

## CMP015 · warning · host device passed through

```yaml
    devices:
      - /dev/mem:/dev/mem
```

Devices are kernel surfaces, not files. `/dev/mem` is physical memory; a GPU or
USB passthrough is a driver stack the host also uses.

**Fix:** pass a single device node, or use a purpose-built sidecar.