// Per-database modes against the running proxy (run.sh's, on <port>): adds a
// second database, app2, to its config in observe mode while app stays in
// enforce, reloads, and checks which mode each statement runs under. Restores
// the config at the end. Test-only credentials.
// Usage: node modes.mjs <mysql2 dir> <port> <admin port> <CA> <config> <tenant-guard binary> <audit log>
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

const [modDir, port, adminPort, caPath, configPath, tg, auditPath] = process.argv.slice(2);
const mysql = createRequire(path.join(modDir, 'x.js'))('mysql2/promise');
const ca = readFileSync(caPath);
const original = readFileSync(configPath, 'utf8');

let pass = 0, fail = 0;
const ok = (name) => { pass++; console.log(`  ok    ${name}`); };
const bad = (name, detail) => { fail++; console.log(`  FAIL  ${name}\n        ${detail}`); };
const check = (name, expected, actual) => {
  const e = JSON.stringify(expected), a = JSON.stringify(actual);
  e === a ? ok(name) : bad(name, `expected ${e}, got ${a}`);
};
const has = (name, text, part) => (text.includes(part) ? ok(name) : bad(name, `expected "${part}" in: ${text}`));

const sign = (tenant) => execFileSync(tg, ['-c', configPath, 'token', 'sign', '--tenant', tenant], { encoding: 'utf8' }).trim();
const connect = (database) => mysql.createConnection({
  host: '127.0.0.1', port: Number(port), user: 'app', password: 'app-test-pw', database, ssl: { ca },
});
async function reload() {
  const r = await fetch(`http://127.0.0.1:${adminPort}/reload`, { method: 'POST' });
  return { status: r.status, body: await r.text() };
}
async function error(p) {
  try { await p; return 'no error'; } catch (e) { return e.message; }
}
const edit = (from, to) => {
  const s = readFileSync(configPath, 'utf8');
  if (!s.includes(from)) throw new Error(`config has no "${from}"`);
  writeFileSync(configPath, s.replace(from, to));
};
const count = async (c, sql) => (await c.query(sql))[0][0].n;
/** The audit lines written since `mark` (a byte offset). */
const auditSince = (mark) => readFileSync(auditPath).subarray(mark).toString('utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const auditMark = () => readFileSync(auditPath).length;

try {
  edit('databases = ["app"]', 'databases = ["app", "app2"]');
  edit('tenant = ["orders",', 'tenant = ["notes", "orders",');
  edit('mode = "enforce"', 'mode = "enforce"\n\n[policy.databases]\napp2 = "observe"');
  let r = await reload();
  check('reload with app2 in observe', 200, r.status);
  has('the reload names each mode', r.body, 'mode enforce (app2: observe)');

  const T1 = sign('1');
  const a2 = await connect('app2');
  await a2.query(`SET @__tenant = '${T1}'`);
  const a1 = await connect('app');
  await a1.query(`SET @__tenant = '${T1}'`);

  console.log('Each database in its own mode:');
  let mark = auditMark();
  check('app2 observes: every tenant\'s notes come back', 3, await count(a2, 'SELECT COUNT(*) AS n FROM notes'));
  const seen = auditSince(mark).find((e) => e.decision === 'would_rewrite');
  check('and the audit line says observe', 'observe', seen?.mode);
  check('app enforces: app2.notes named from app is filtered', 2, await count(a1, 'SELECT COUNT(*) AS n FROM app2.notes'));
  has('app enforces: a denied table is refused', await error(a1.query('SELECT * FROM platform_users')), 'tenant-guard');

  console.log('A statement naming another database takes the stricter mode:');
  has('from app2, app.platform_users is refused', await error(a2.query('SELECT * FROM app.platform_users')), 'tenant-guard');
  check('from app2, app.orders is filtered to tenant 1', 0,
    await count(a2, 'SELECT COUNT(*) AS n FROM app.orders WHERE tenant_id <> 1'));
  check('a join across both is filtered on both sides', 0,
    await count(a2, 'SELECT COUNT(*) AS n FROM notes JOIN app.orders o ON o.tenant_id = notes.tenant_id WHERE notes.tenant_id <> 1'));

  console.log('USE moves the session between modes:');
  await a2.query('USE app');
  has('after USE app, the denied table is refused', await error(a2.query('SELECT * FROM platform_users')), 'tenant-guard');
  await a2.query('USE app2');
  check('after USE app2, observe again', 3, await count(a2, 'SELECT COUNT(*) AS n FROM notes'));

  console.log('Prepared statements follow the database:');
  const sql = 'SELECT COUNT(*) AS n FROM app2.notes WHERE id > ?';
  check('prepared in app2: observe', 3, (await a2.execute(sql, [0]))[0][0].n);
  await a2.query('USE app');
  check('executed after USE app: prepared again and enforced', 2, (await a2.execute(sql, [0]))[0][0].n);
  await a2.query('USE app2');
  check('back in app2: observe again', 3, (await a2.execute(sql, [0]))[0][0].n);

  console.log('A strict database:');
  edit('app2 = "observe"', 'app2 = "strict"');
  r = await reload();
  check('reload with app2 strict', 200, r.status);
  has('strict: a filter on another tenant is refused', await error(a2.query('SELECT COUNT(*) AS n FROM notes WHERE tenant_id = 2')), 'strict_conflict');
  has('strict from app too, when the statement names app2',
    await error(a1.query('SELECT COUNT(*) AS n FROM app2.notes WHERE tenant_id = 2')), 'strict_conflict');
  check('app itself stays enforce: the same filter is rewritten, not refused', 0,
    await count(a1, 'SELECT COUNT(*) AS n FROM orders WHERE tenant_id = 2'));

  console.log('A mode for a database that is not guarded:');
  edit('app2 = "strict"', 'app2 = "strict"\napp3 = "observe"');
  r = await reload();
  check('refused', 500, r.status);
  has('naming the database', r.body, '`app3`');

  await a1.end();
  await a2.end();
} finally {
  writeFileSync(configPath, original);
  const r = await reload();
  check('the original config is restored', 200, r.status);
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
