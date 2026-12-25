# Go (`database/sql`)

## Connection

```go
cfg := mysql.NewConfig()          // github.com/go-sql-driver/mysql
cfg.User, cfg.Passwd, cfg.DBName = "app", os.Getenv("DB_PASSWORD"), "app"
cfg.Net, cfg.Addr = "tcp", "127.0.0.1:3307"
cfg.TLSConfig = "tg"              // registered with mysql.RegisterTLSConfig
db, err := sql.Open("mysql", cfg.FormatDSN())
```

## Binding

`*sql.DB` is a pool: each `db.Query` may use a different connection. Take one
with `db.Conn` (or a `*sql.Tx`) for the request and bind it:

```go
func withTenant(ctx context.Context, db *sql.DB, tenant, actor string, work func(*sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close() // back to the pool
	if _, err := conn.ExecContext(ctx, "SET @__tenant = '"+TenantToken(tenant, key, 300, actor)+"'"); err != nil {
		return err
	}
	return work(conn)
}
```

`TenantToken` is the Go signer from [Token format](token-format.md#signers).
A token is base64url and dots, so it's safe to inline. Without
`interpolateParams=true`, a `?` would make the `SET` a server-side prepared
statement.

Every query must go through `conn` (or a `tx` from `conn.BeginTx`), not `db`.
A query on `db` takes any connection from the pool, bound to some other
request's tenant or to none.

`database/sql` doesn't reset a connection when it goes back to the pool. Every
`withTenant` binds again, and anything that runs on `db` directly must touch no
tenant tables.

## Platform jobs

Open a second `*sql.DB` with a login pinned to `*` or `*:ro` for migrations and
reports. Then the request code's pool can't reach other tenants at all.
