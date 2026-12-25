# Spring Boot

## Connection

```properties
spring.datasource.url=jdbc:mysql://127.0.0.1:3307/app?sslMode=VERIFY_CA&useServerPrepStmts=true
spring.datasource.username=app
spring.datasource.password=${DB_PASSWORD}
```

MariaDB Connector/J (`jdbc:mariadb://`) works the same way.

## Binding

HikariCP hands out a connection for each transaction. Bind inside the
transaction, as its first statement, so the binding and the queries share one
connection. For requests with a transaction per request
(`spring.jpa.open-in-view` or `@Transactional` services), a small aspect does it:

```java
@Aspect
@Component
@Order(Ordered.LOWEST_PRECEDENCE)      // inside the transaction advice
public class BindTenantAspect {
    private final JdbcTemplate jdbc;
    private final byte[] key;                  // the token key file's content, trimmed
    public BindTenantAspect(JdbcTemplate jdbc, @Value("${tenant-guard.key}") String key) {
        this.jdbc = jdbc;
        this.key = key.strip().getBytes(StandardCharsets.ISO_8859_1);
    }

    @Before("@within(org.springframework.transaction.annotation.Transactional) || @annotation(org.springframework.transaction.annotation.Transactional)")
    public void bind() throws Exception {
        var tenant = CurrentTenant.get();      // set by your security filter from the authenticated user
        if (tenant != null) {
            // TenantToken: the Java signer from the Token format page.
            jdbc.execute("SET @__tenant = '" + TenantToken.sign(tenant.toString(), key, 300, "user:" + CurrentTenant.user()) + "'");
        }
    }
}
```

Spring's transaction manager binds the connection to the thread, so the `SET`
and the repository calls inside one transaction use the same connection.
Outside a transaction, each repository call may get a different connection,
so tenant data access belongs inside transactions.

HikariCP doesn't reset connections when they go back to the pool. A
transaction that skips binding would run with the last tenant bound on its
connection. Have every transactional entry point bind, and keep code that has
no tenant on a separate data source.

## Migrations (Flyway, Liquibase)

Give them their own data source with a login pinned to `*`:

```properties
spring.flyway.url=jdbc:mysql://127.0.0.1:3307/app
spring.flyway.user=migrate
spring.flyway.password=${DB_MIGRATE_PASSWORD}
```
