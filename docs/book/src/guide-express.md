# Express / NestJS

## Connection

```js
import mysql from 'mysql2/promise';

const pool = mysql.createPool({
  host: '127.0.0.1', port: 3307, user: 'app', password: process.env.DB_PASSWORD, database: 'app',
  ssl: { ca: readFileSync('proxy-ca.pem') },
});
```

## Binding

`pool.query()` may run each call on a different connection. For tenant work,
take one connection for the request, bind it, and release it at the end:

```js
// The Node signer from the Token format page.
import { tenantToken } from './tenant-token.mjs';

app.use(async (req, res, next) => {
  if (!req.user) return next();                   // set by your auth middleware
  const conn = await pool.getConnection();
  res.on('close', () => conn.release());
  await conn.query('SET @__tenant = ?', [tenantToken(req.user.tenantId, KEY, 300, `user:${req.user.id}`)]);
  req.db = conn;                                   // route handlers use req.db, never pool
  next();
});
```

`examples/sample-saas/app.mjs` is a complete app built this way.

Another option: open a connection per tenant session with the token as the
`tg_tenant` [connection attribute](binding.md#connection-attribute). It's
bound from the start and returns to that tenant after a reset.

## NestJS

Make the connection request-scoped. A provider with `scope: Scope.REQUEST`
takes a connection from the pool, binds it, and releases it in an interceptor's
`finalize`. With TypeORM, use a `QueryRunner` per request: run the `SET` on
`queryRunner.query()` and pass `queryRunner.manager` to the services.

## Prisma, Sequelize, Knex

These manage their own pools. Bind inside an interactive transaction, as the
first statement (`prisma.$transaction(async (tx) => { await tx.$executeRawUnsafe(...); ... })`,
`sequelize.transaction(...)`, `knex.transaction(...)`). Everything in the
transaction then runs on that one connection.
