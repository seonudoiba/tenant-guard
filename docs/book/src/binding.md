# Binding a tenant

Your application tells the proxy which tenant each connection is working for.
There are three ways to do it, and all three end in the same session state.

| Method | How | Good for |
|---|---|---|
| **Signed token** | `SET @__tenant = '<token>'` after connecting | Any driver; one binding per request |
| **Connection attribute** | The same token as the `tg_tenant` connection attribute | Drivers that can set attributes; bound from the first statement |
| **User mapping** | A login pinned to one tenant in the config | A service that only ever serves one tenant |

## Signed token

Change two things in the application:
1. Point it at the proxy's port (3307) instead of the database's (3306).
2. After connecting, or whenever a pooled connection starts a new request, bind
   the tenant.

```php
// PHP
$db->query("SET @__tenant = '" . tenant_token((string) $tenantId, $key) . "'");
```

```python
# Python
cur.execute("SET @__tenant = %s", [tenant_token(str(tenant_id), key)])
```

```js
// Node.js
await conn.query("SET @__tenant = ?", [tenantToken(tenantId, key)]);
```

The `tenant_token` functions are short, and are shown in full on the
[Token format](token-format.md#signers) page, for PHP, Python, Node.js, Go,
Java and Ruby. Copy one into your code. The [framework guides](guides.md) show
where the binding goes in each framework.

The proxy checks the token and binds the session. The statement never reaches
the database.

The token must be a string literal in a `SET` of its own. If the token is a bad
one, here is what happens:

| Token | Enforce mode | Observe mode |
|---|---|---|
| Valid | Bound; `OK` | Bound; `OK` |
| Bad signature, malformed, wrong version | Error 1105 `tenant-guard: bad_bind bad_token: …` | `OK`, session unchanged, audited as `would_refuse` |
| Expired | Error 1105 `tenant-guard: bad_bind expired_token` | as above |
| `*` or `*:ro` signed with the ordinary key | Error 1105 `bad_bind bad_token: platform tokens need the platform key` | as above |
| Another tenant, inside a transaction | Error 1105 `tenant-guard: bad_bind switch_in_transaction` | as above |

**Switching tenants.** A session may bind again with another token whenever no
transaction is open. Prepared statements made under the old tenant are prepared
again automatically on their next execution, and the client's statement ids
don't change.

**Actor.** A token can carry an actor, such as `user:381` or `admin:17`. The
actor is written to every audit line of the session. It is never used for
decisions.

**Expiry.** By default the expiry is checked when the token binds the session.
A session stays bound after its token expires, until it binds again, resets or
disconnects. Use short lifetimes, for example one request's or one job's worth.
With `[policy] expiry_mode = "per_statement"`, the proxy also checks the expiry
before every statement. Once the token has expired, it refuses statements
(`bad_bind expired_token`) until the session binds again. Use this setting for
long-lived sessions that must not outlive their token.

## Connection attribute

Drivers that support connection attributes can send the token in the login
handshake under the key `tg_tenant`. The session is then bound from its first
statement, with no extra round trip:

```js
// Node.js mysql2
mysql.createConnection({ /* … */ connectAttributes: { tg_tenant: tenantToken(tenantId, key) } });
```

- **Bad token:** in enforce mode, it refuses the login. In observe mode, the
  login goes ahead unbound and the failure is audited.
- **Expiry:** checked at login only.
- **Reset:** a connection reset (`COM_RESET_CONNECTION`, which pools send
  between uses) returns the session to this tenant.

## User mapping

A login can be pinned to one tenant in the config:

```toml
[[frontend.users]]
name = "shop42"
caching_sha2_hash = "$A$005$…"
tenant = 42                      # or "*" / "*:ro" for a platform login
actor = "service:shop42"         # in the audit log; default: the login name
```

Its sessions:
- are bound from login, and stay bound after a reset;
- refuse a token for any other tenant (`bad_bind pinned_login: …`);
- accept a token for its own tenant, which sets the actor.

## Platform access

| Need | Token | Effect |
|---|---|---|
| Support: see what one tenant sees | tenant `42`, actor `admin:17` | Exactly the tenant's view, fully filtered; the audit log shows the admin acting as tenant 42 |
| Reports across all tenants | tenant `*:ro` | Reads pass unchanged; every write is refused (`readonly_platform`) |
| Migrations, cron jobs, platform tools | tenant `*` | Everything passes unchanged |

- **Platform key:** `*` and `*:ro` tokens must be signed with the platform key
  (`[token] platform_secret_file`), so ordinary request code can't make one by
  mistake. Keep that key out of web servers.
- **Audit:** every statement of a platform session is written to the audit
  log, even with `log_passes` off, and counted in
  `tg_platform_statements_total`.
- **Support work:** prefer impersonating the tenant to using `*`.
- **Expected actors:** `[policy] platform_actors = ["job:*", "migrate"]` lists
  the actors that may bind `*` or `*:ro` (`job:*` matches a prefix). A platform
  binding by any other actor still goes through, but the proxy logs it, adds
  `unexpected_platform_actor` to its audit line and counts it in
  `tg_platform_unexpected_actor_total`, which
  `deploy/monitoring/alerts.yml` alerts on.

## Before a tenant is bound

An unbound session can run statements that touch no table: driver start-up
queries (`SELECT @@version`, `SET NAMES`, `SET autocommit`, `SHOW VARIABLES`),
transactions, and the binding itself. A statement that names a table is
refused with `bad_bind no tenant is bound to this session`.
