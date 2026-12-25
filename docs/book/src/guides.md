# Framework guides

Every framework needs the same three changes:

1. **Point the database connection at the proxy** (port 3307), with the login
   from `[[frontend.users]]`. Nothing else in the connection settings changes.
2. **Bind the tenant at the start of each unit of work**: a web request, a
   queued job, a console command. Run `SET @__tenant = '<token>'` on the
   connection that unit of work uses, before its first query. Sign the token on
   the server, from the authenticated user: never take the tenant from the
   request. The signing function is [ten lines](token-format.md#signers).
3. **Give platform work its own login.** Migrations and cross-tenant jobs
   should use a login pinned to `*` or `*:ro` in the config
   (`tenant = "*"`, see [User mapping](binding.md#user-mapping)), or sign
   platform tokens with the platform key. Don't make one available to request code.

Two rules about connection pools:

- **A binding stays on the connection** until it binds again, resets or closes.
  A request that skips binding would run with the tenant of whichever request
  used that connection last. Bind in a middleware that runs for every request,
  or reset the connection when it goes back to the pool. Pools that send
  `COM_RESET_CONNECTION` return the session to its login's own binding.
- **Bind on the connection you then use.** With a pool that hands out a
  connection for each query (Go's `database/sql`, Node's `pool.query`), take
  one connection for the whole request.

| Guide | Driver | Prepared statements |
|---|---|---|
| [Laravel](guide-laravel.md) | PDO MySQL | server (Laravel's default) |
| [Symfony](guide-symfony.md) | Doctrine DBAL on PDO MySQL | as configured |
| [Django](guide-django.md) | mysqlclient | client-side |
| [Rails](guide-rails.md) | mysql2 / trilogy | off by default |
| [Spring Boot](guide-spring-boot.md) | Connector/J with HikariCP | as configured |
| [Express / NestJS](guide-express.md) | mysql2 | `execute()` on the server |
| [Go](guide-go.md) | go-sql-driver/mysql | server |

[`conformance/`](https://github.com/seonudoiba/tenant-guard/tree/main/conformance)
runs each of these drivers through the proxy in CI. The sample app in
`examples/sample-saas` uses the pattern from the Express guide.
