# tenant-guard Helm chart

Runs [tenant-guard](https://github.com/seonudoiba/tenant-guard), the MySQL/MariaDB
proxy that enforces tenant isolation, on Kubernetes 1.29 or later, in one of two modes:

| Mode | What the chart makes | Applications connect to |
|---|---|---|
| `standalone` (default) | A Deployment (2 replicas), a Service, a PodDisruptionBudget, the config and the secrets | `<release>-tenant-guard.<namespace>.svc:3307` |
| `sidecar` | Only the config and the secrets; the release notes print the container to add to your application's pod | `127.0.0.1:3307` in the pod |

## Install

There is no public image yet. Build `deploy/docker/Dockerfile` and push it to a
registry your cluster can pull from.

```bash
docker build -f deploy/docker/Dockerfile -t registry.example.com/tenant-guard:0.0.1 .
docker push registry.example.com/tenant-guard:0.0.1

# The files the config names in /etc/tenant-guard/secrets
kubectl create secret generic tenant-guard-secrets \
  --from-file=backend.pass --from-file=token.key --from-file=platform.key

helm install tenant-guard ./deploy/helm/tenant-guard \
  --set image.repository=registry.example.com/tenant-guard \
  --set secrets.existingSecret=tenant-guard-secrets \
  --set-file config=tenant-guard.toml
```

## The config

`config` is your `tenant-guard.toml`, as a string. The chart runs it through
Helm's `tpl`, so the listen addresses can follow the chart's values:

```toml
[listen]
addr = "{{ include "tenant-guard.listenAddr" . }}"        # 0.0.0.0:3307, or 127.0.0.1:3307 as a sidecar
admin_addr = "{{ include "tenant-guard.adminAddr" . }}"   # 127.0.0.1:9307, or 0.0.0.0:9307 with metrics

[backend]
addr = "mysql.db.svc:3306"
password_file = "/etc/tenant-guard/secrets/backend.pass"

[token]
secret_file = "/etc/tenant-guard/secrets/token.key"
platform_secret_file = "/etc/tenant-guard/secrets/platform.key"

[audit]
path = "-"                                                # to kubectl logs
```

The config is mounted at `/etc/tenant-guard/config/tenant-guard.toml`, and the
secrets at `/etc/tenant-guard/secrets/`. Name secret files by their full path, as
above. To manage the ConfigMap yourself, set `existingConfigMap`; it needs a
`tenant-guard.toml` key.

For tests, `secrets.files` makes the Secret from values instead of
`secrets.existingSecret`. The values then end up in the Helm release, so use a
Secret you manage elsewhere.

## Changing the config

By default (`rollOnConfigChange: true`), `helm upgrade` with a changed config or
chart-made Secret replaces the pods one at a time: a new pod is ready before an
old one stops. Open connections to an old pod are closed when it stops.

With `rollOnConfigChange: false`, the pods keep running. The kubelet updates the
mounted files within about a minute, and a reload in each pod applies what a
reload can apply:

```bash
kubectl exec <pod> -- tenant-guard reload
```

Listen addresses, the backend, `[audit]`, `[limits]` and `tenancy.id_type` still
need a restart: `kubectl rollout restart deploy/<release>-tenant-guard`.

## Sidecar mode

```bash
helm install tenant-guard ./deploy/helm/tenant-guard --set mode=sidecar \
  --set secrets.existingSecret=tenant-guard-secrets --set-file config=tenant-guard.toml
helm get notes tenant-guard
```

The notes hold an `initContainers` entry and three `volumes`. Add them to the
`spec.template.spec` of your application's Deployment, in the same namespace.

The entry is a native sidecar (`restartPolicy: Always`):
- it starts, and passes its startup probe, before the application's containers start;
- it stops after them;
- it listens on `127.0.0.1` only, so nothing outside the pod reaches it.

To use the Unix socket, set `socket = "/run/tenant-guard/mysqld.sock"` in the
config, and mount the `tenant-guard-run` volume in the application container too.

Each application pod has its own proxy and its own backend connections. Count
them against the database's `max_connections`.

## Health and metrics

The probes run `tenant-guard health` in the container, so the admin endpoint can
stay on `127.0.0.1`.

With `metrics.enabled=true` (standalone only), the admin endpoint listens on all
addresses, and the Service gets a `metrics` port with `/metrics`.
`metrics.serviceMonitor.enabled=true` adds a ServiceMonitor for the Prometheus
Operator. Anything that can reach that port can also `POST /reload`, so limit it
with a NetworkPolicy.

## Security

The pod runs as uid 65532 with no capabilities and a read-only root filesystem,
with seccomp `RuntimeDefault`. It doesn't mount a service account token, since the
proxy doesn't call the Kubernetes API.

The proxy only protects the database if the database accepts the application's
traffic from the proxy alone. Use a NetworkPolicy on the database pods, or
`GRANT ... @'<proxy address>'`, so that applications can't connect around it.

## Values

| Value | Default | |
|---|---|---|
| `mode` | `standalone` | or `sidecar` |
| `image.repository`, `image.tag`, `image.pullPolicy` | `tenant-guard`, appVersion, `IfNotPresent` | |
| `config` | a skeleton | the `tenant-guard.toml`, rendered with `tpl` |
| `existingConfigMap` | | instead of `config` |
| `secrets.existingSecret` / `secrets.files` | | one of them is required |
| `ports.mysql`, `ports.admin` | `3307`, `9307` | container ports; the config must listen on them |
| `listenHost` | `0.0.0.0` standalone, `127.0.0.1` sidecar | |
| `rollOnConfigChange` | `true` | |
| `replicaCount` | `2` | |
| `service.type`, `service.port`, `service.nodePort` | `ClusterIP`, `3307` | |
| `metrics.enabled`, `metrics.serviceMonitor.enabled` | `false`, `false` | |
| `podDisruptionBudget.enabled`, `.maxUnavailable` | `true`, `1` | only with more than one replica |
| `resources` | 50m CPU and 64Mi requested, 256Mi limit | |
| `env` | `[]` | e.g. for `password_env` |
| `serviceAccount`, `podAnnotations`, `podLabels`, `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`, `imagePullSecrets`, `terminationGracePeriodSeconds` | | as usual |

`tests/e2e/helm.sh` in the repository tests the chart in k3s: both modes,
logins and isolation through it, metrics, reload, and upgrades with and without a
restart.
