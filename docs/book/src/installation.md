# Installation

tenant-guard is one binary, `tenant-guard`. It reads one config file,
`tenant-guard.toml`, plus the secret files that config names. No releases are
published yet, so every option below starts from a clone of the repository.

| Way | Build it with | Good for |
|---|---|---|
| `.deb` / `.rpm` package | `deploy/packaging/build.sh` | A proxy on the database host or an application host |
| Static binary | `deploy/packaging/build.sh` | Any Linux x86_64, no dependencies |
| Container image | `deploy/docker/Dockerfile` | Docker, Compose, Kubernetes |
| Helm chart | `deploy/helm/tenant-guard` | Kubernetes, standalone or as a sidecar |
| From source | `cargo build --release -p tenant-guard` | Development; Windows and macOS |

Wherever it runs, the database must accept the application's traffic only from
the proxy. See [Threat model](threat-model.md#the-database-must-only-accept-the-proxy).

## Packages and the static binary

```bash
deploy/packaging/build.sh        # needs Docker; writes target/dist/
sudo apt install ./target/dist/tenant-guard_0.0.1-1_amd64.deb
# or
sudo dnf install ./target/dist/tenant-guard-0.0.1-1.x86_64.rpm
```

`build.sh` builds a static musl binary, `tenant-guard-<version>-linux-x86_64`,
in Docker. It then wraps the binary in a `.deb` and an `.rpm` with
[nfpm](https://nfpm.goreleaser.com) and writes `SHA256SUMS`.

A package:
- creates the `tenant-guard` system user;
- installs the binary in `/usr/bin` and the systemd unit;
- puts the example config at `/etc/tenant-guard/tenant-guard.toml`, readable
  only by root and the `tenant-guard` group, with an empty `secrets/` folder
  beside it.

It doesn't start the service. Edit the config first, then:

```bash
sudo tenant-guard -c /etc/tenant-guard/tenant-guard.toml check-config
sudo systemctl enable --now tenant-guard
```

Upgrades and removal:
- An upgrade restarts a running service and keeps the edited config.
- Removing the package stops the service, and keeps the config, the secrets and
  the user.
- `apt purge` also deletes the config file.
- `dnf remove` keeps an edited config as `tenant-guard.toml.rpmsave`.

## systemd without a package

The unit is
[`deploy/systemd/tenant-guard.service`](https://github.com/seonudoiba/tenant-guard/blob/master/deploy/systemd/tenant-guard.service):

```bash
sudo install -m 755 tenant-guard /usr/bin/tenant-guard
sudo install -m 644 deploy/systemd/tenant-guard.sysusers /usr/lib/sysusers.d/tenant-guard.conf
sudo systemd-sysusers                       # creates the tenant-guard user and group
sudo install -m 644 deploy/systemd/tenant-guard.service /etc/systemd/system/
sudo chown -R root:tenant-guard /etc/tenant-guard && sudo chmod -R u=rwX,g=rX,o= /etc/tenant-guard
sudo systemctl daemon-reload && sudo systemctl enable --now tenant-guard
```

How the unit runs the proxy:
- **User and sandbox:** it runs as the `tenant-guard` user, with no capabilities
  and a read-only view of the system.
- **Start and stop:** it runs `check-config` before every start, restarts the
  proxy after a crash, and stops it with SIGTERM.
- **Reload:** `systemctl reload` runs `tenant-guard reload`. If the new config
  is refused, the reload fails and says why.
- **Unix socket:** put it in `/run/tenant-guard/`, and add the application's
  user to the `tenant-guard` group so it can connect.
- **Audit log:** with `path = "-"`, audit lines go to the journal
  (`journalctl -u tenant-guard`). An audit file belongs in
  `/var/log/tenant-guard/`, the only other directory the service can write to.

## Docker

```bash
docker build -f deploy/docker/Dockerfile -t tenant-guard .
docker run -d --name tenant-guard -p 3307:3307 -p 127.0.0.1:9307:9307 \
  -v /etc/tenant-guard:/etc/tenant-guard:ro tenant-guard
```

The image is a release build on distroless Debian. It has no shell and runs as
`nonroot` (uid 65532).

It reads `/etc/tenant-guard/tenant-guard.toml`, so mount the folder that holds
the config and its secrets there, read-only. In a container, listen on all
addresses and send the audit log to standard output:

```toml
[listen]
addr = "0.0.0.0:3307"
admin_addr = "0.0.0.0:9307"   # publish it to the host only: -p 127.0.0.1:9307:9307

[audit]
path = "-"                    # to docker logs
```

Everyday commands:

```bash
docker exec tenant-guard tenant-guard reload        # or: docker kill -s HUP tenant-guard
docker exec tenant-guard tenant-guard token sign --tenant 42
```

- **Health check:** the image runs `tenant-guard health`, which asks the admin
  endpoint for `/healthz`.
- **Stopping:** `docker stop` sends SIGTERM, and the proxy shuts down cleanly.
- **Config path:** every command also reads it from `TENANT_GUARD_CONFIG`,
  which the image sets.
- **Low memory:** if the build runs out of memory, pass
  `--build-arg CARGO_BUILD_JOBS=2`.

## Kubernetes

The Helm chart is in
[`deploy/helm/tenant-guard`](https://github.com/seonudoiba/tenant-guard/tree/master/deploy/helm/tenant-guard),
and its README lists every value. Push the image to a registry your cluster can
pull from, then:

```bash
kubectl create secret generic tenant-guard-secrets \
  --from-file=backend.pass --from-file=token.key --from-file=platform.key
helm install tenant-guard ./deploy/helm/tenant-guard \
  --set image.repository=registry.example.com/tenant-guard \
  --set secrets.existingSecret=tenant-guard-secrets \
  --set-file config=tenant-guard.toml
```

The chart runs in one of two modes:
- **`standalone`** (the default): two replicas behind a Service, with a
  PodDisruptionBudget.
- **`sidecar`**: the chart holds only the config and secrets. `helm get notes`
  prints a native sidecar container to add to your application's pod. The
  sidecar listens on `127.0.0.1`.

The config is mounted at `/etc/tenant-guard/config/`, and the secrets at
`/etc/tenant-guard/secrets/`, so name secret files by their full path.

A `helm upgrade` that changes the config replaces the pods one at a time. With
`rollOnConfigChange=false`, the pods keep running instead, and
`kubectl exec <pod> -- tenant-guard reload` applies the change.

## From source

```bash
cargo build --release -p tenant-guard     # Rust 1.85 or later; target/release/tenant-guard
```

The Unix socket listener needs a Unix system. Everything else also runs on
Windows and macOS, which is handy for development.
