// Writes to a derived table (order_lines, whose tenant is its order's): the
// order a row points to must be one of the session's tenant's, checked on the
// backend before the write is sent. Text queries and prepared statements, with
// Node's mysql2 driver. Tenant 1 owns orders 100 and 101, tenant 2 owns 200
// (seed.sql). Test-only credentials.
// Usage: node derived.mjs <mysql2 dir> <port> <CA> <token 1> <token 2>
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const [modDir, port, caPath, T1, T2] = process.argv.slice(2);
const mysql = createRequire(path.join(modDir, 'x.js'))('mysql2/promise');
const ca = readFileSync(caPath);

let pass = 0, fail = 0;
const ok = (name) => { pass++; console.log(`  ok    ${name}`); };
const bad = (name, detail) => { fail++; console.log(`  FAIL  ${name}\n        ${detail}`); };
const check = (name, expected, actual) => {
  const e = JSON.stringify(expected), a = JSON.stringify(actual);
  e === a ? ok(name) : bad(name, `expected ${e}, got ${a}`);
};
async function refused(name, code, p) {
  try { await p; bad(name, 'no error'); } catch (e) { (e.message || '').includes(code) ? ok(name) : bad(name, e.message); }
}
const connect = (token) => mysql.createConnection({
  host: '127.0.0.1', port: Number(port), user: 'app', password: 'app-test-pw', database: 'app',
  ssl: { ca }, connectAttributes: { tg_tenant: token },
});
// Lines with this qty belong to this test.
const lines = async (c, order) =>
  Number((await c.query('SELECT COUNT(*) AS n FROM order_lines WHERE qty IN (77, 78) AND order_id = ?', [order]))[0][0].n);

const t1 = await connect(T1);
const t2 = await connect(T2);
try {
  console.log('Text queries:');
  await t1.query('INSERT INTO order_lines (order_id, qty) VALUES (100, 77)');
  check('a line for one of the tenant\'s orders is inserted', 1, await lines(t1, 100));
  await refused('a line for another tenant\'s order is refused', 'tenant_mismatch',
    t1.query('INSERT INTO order_lines (order_id, qty) VALUES (200, 77)'));
  await refused('one row for another tenant\'s order refuses the whole insert', 'tenant_mismatch',
    t1.query('INSERT INTO order_lines (order_id, qty) VALUES (101, 77), (200, 77)'));
  await refused('an order that does not exist is refused', 'tenant_mismatch',
    t1.query('INSERT INTO order_lines (order_id, qty) VALUES (999999, 77)'));
  check('nothing was inserted under tenant 2\'s order', 0, await lines(t2, 200));
  check('nor the refused row for tenant 1\'s order', 0, await lines(t1, 101));
  await refused('moving a line to another tenant\'s order is refused', 'tenant_mismatch',
    t1.query('UPDATE order_lines SET order_id = 200 WHERE qty = 77'));
  await t1.query('UPDATE order_lines SET order_id = 101 WHERE qty = 77');
  check('moving a line to the tenant\'s other order works', 1, await lines(t1, 101));
  await refused('NULL is refused', 'derived_write',
    t1.query('INSERT INTO order_lines (order_id, qty) VALUES (NULL, 77)'));
  await refused('INSERT ... SELECT is refused', 'derived_write',
    t1.query('INSERT INTO order_lines (order_id, qty) SELECT id, 77 FROM orders'));

  console.log('Prepared statements:');
  await t1.execute('INSERT INTO order_lines (order_id, qty) VALUES (?, ?)', [100, 78]);
  check('a parameter for one of the tenant\'s orders is inserted', 1,
    Number((await t1.query('SELECT COUNT(*) AS n FROM order_lines WHERE qty = 78'))[0][0].n));
  await refused('a parameter for another tenant\'s order is refused', 'tenant_mismatch',
    t1.execute('INSERT INTO order_lines (order_id, qty) VALUES (?, ?)', [200, 78]));
  await refused('as a string too', 'tenant_mismatch',
    t1.execute('INSERT INTO order_lines (order_id, qty) VALUES (?, ?)', ['200', 78]));
  await refused('a NULL parameter is refused', 'tenant_mismatch',
    t1.execute('INSERT INTO order_lines (order_id, qty) VALUES (?, ?)', [null, 78]));
  await refused('UPDATE to another tenant\'s order is refused', 'tenant_mismatch',
    t1.execute('UPDATE order_lines SET order_id = ? WHERE qty = ?', [200, 78]));
  check('nothing reached tenant 2\'s order', 0, await lines(t2, 200));
  await t1.execute('UPDATE order_lines SET order_id = ? WHERE qty = ?', [101, 78]);
  check('UPDATE to the tenant\'s own order works', 2, await lines(t1, 101));
} finally {
  await t1.query('DELETE FROM order_lines WHERE qty IN (77, 78)');
  await t1.end();
  await t2.end();
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
