// Conformance checks (README.md) for Node mysql2; execute() prepares on the server.
import fs from 'node:fs';
import mysql from 'mysql2/promise';

const env = (k) => { const v = process.env[k]; if (v === undefined) { console.error(`${k} not set`); process.exit(2); } return v; };
let failures = 0;
async function check(name, f) {
  let why;
  try { why = await f(); } catch (e) { why = `${e.name}: ${e.message}`; }
  if (why === true || why === undefined) console.log(`ok - ${name}`);
  else { console.log(`not ok - ${name}: ${why}`); failures++; }
}
const eq = (got, want) => JSON.stringify(got) === JSON.stringify(want) ? true : `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`;
async function refused(p, code) {
  try { await p; return 'not refused'; } catch (e) { return e.message.includes(`tenant-guard: ${code}`) ? true : `wrong error: ${e.message}`; }
}

let db;
const one = async (sql) => Object.values((await db.query(sql))[0][0])[0];
const q = 'SELECT COUNT(*) AS n FROM orders WHERE id = ?';
const prepared = async (id) => (await db.execute(q, [id]))[0][0].n;

await check('connect', async () => {
  db = await mysql.createConnection({
    host: env('TG_HOST'), port: Number(env('TG_PORT')), user: env('TG_USER'), password: env('TG_PASSWORD'), database: 'app',
    ssl: { ca: fs.readFileSync(env('TG_CA')) },
  });
  return eq(await one('SELECT 1'), 1);
});
await check('unbound', () => refused(one('SELECT COUNT(*) FROM orders'), 'bad_bind'));
await check('bind', async () => { await db.query('SET @__tenant = ?', [env('TG_T1')]); return eq(await one('SELECT COUNT(*) FROM orders'), 2); });
await check('prepared', async () => eq([await prepared(200), await prepared(100)], [0, 1]));
await check('insert', async () => {
  await db.execute('INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)', [10, '12.34', 'NG']);
  const n = await one('SELECT COUNT(*) FROM orders');
  if (n !== 3) return `count ${n} after insert`;
  return eq((await db.query('DELETE FROM orders WHERE total = 12.34'))[0].affectedRows, 1);
});
await check('refused', () => refused(db.query('SELECT * FROM platform_users'), 'deny_table'));
await check('after_error', async () => eq(await one('SELECT 1'), 1));
await check('switch', async () => {
  await db.query(`SET @__tenant = '${env('TG_T2')}'`);
  return eq([await one('SELECT COUNT(*) FROM orders'), await prepared(200)], [1, 1]);
});
await check('transaction', async () => {
  await db.beginTransaction();
  const [r] = await db.query('UPDATE orders SET paid = 1 WHERE id = 100');
  await db.rollback();
  return eq(r.affectedRows, 0);
});
await db?.end().catch(() => {});
process.exit(failures ? 1 : 0);
