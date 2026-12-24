# Quick start

This page runs tenant-guard in front of a throwaway MySQL in Docker. Then it
shows a tenant session that sees only its own rows. You need Docker and a clone
of the repository. Every command runs from the repository root.

The whole page is one script, [`quick-start.sh`](quick-start.sh), and the
project's tests run it.

## 1. Build the image

No image is published yet, so build it from source. The first build takes a few
minutes.

```bash
{{#include quick-start.sh:build}}
```

## 2. Start a database

```bash
{{#include quick-start.sh:database}}
```

## 3. Create a schema with two tenants

`orders` has a `tenant_id` column. `tenants` holds one row per tenant. The proxy
gets its own database user, which can only read and write data.

```bash
{{#include quick-start.sh:schema}}
```

## 4. Make the secrets

tenant-guard needs three secrets:
- a key to check tenant tokens with;
- a second key for platform tokens, which can see every tenant;
- the password of its database user.

The application logs in to the proxy with its own user (`app`). The config
stores that password as a hash.

```bash
{{#include quick-start.sh:secrets}}
```

## 5. Write the config

```bash
{{#include quick-start.sh:config}}
```

This config does four things:
- It guards the `app` database.
- `orders` is a **tenant** table, so every statement on it gets a `tenant_id`
  condition.
- `tenants` is the **root** table, so a tenant sees only its own row in it.
- Any other table is refused, because it isn't listed.

`enforce` mode rewrites and refuses. On a live application you would start in
`observe` mode instead; see [Modes and rollout](modes-and-rollout.md).

## 6. Run the proxy

```bash
{{#include quick-start.sh:run}}
```

`check-config` loads the config the way `run` does and prints
`configuration OK`.

## 7. Connect as a tenant

An application tells the proxy which tenant it serves with a signed token:
`SET @__tenant = '<token>'`. Here the proxy's own command signs one for tenant 1.
A real application signs its own tokens; see [Binding a tenant](binding.md).

```bash
{{#include quick-start.sh:query}}
```

The query has no `WHERE`, but only tenant 1's orders come back:

```text
id	item
1	anvil
2	rocket
```

## 8. See what it stops

```bash
{{#include quick-start.sh:refuse}}
```

- Asking for tenant 2's rows returns nothing: the proxy adds
  `AND orders.tenant_id = 1`, so the query can't match tenant 2's rows.
- `DELETE FROM tenants` fails with error 1142,
  `tenant-guard: root_insert_delete`. A tenant can't delete tenants.
- The container's log is the [audit log](audit-log.md). It has one JSON line for
  each rewrite and refusal, with the original and the rewritten SQL.

## 9. Clean up

```bash
{{#include quick-start.sh:cleanup}}
```

## Next

- [Installation](installation.md): packages, systemd, Docker and Kubernetes.
- [The table registry](registry.md): generate the table list from your own
  schema with `tenant-guard registry draft`.
- [Binding a tenant](binding.md): sign tokens in your application.
