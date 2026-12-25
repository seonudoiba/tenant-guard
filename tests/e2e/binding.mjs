// Binding at login, with Node's mysql2 driver: a token in the `tg_tenant`
// connection attribute, and a login pinned to a tenant in the config (`shop2`,
// tenant 2). Also COM_RESET_CONNECTION (mysql2's reset(), which pools use),
// which returns to the login's own binding, and the audit lines.
// Test-only credentials.
// Usage: node binding.mjs <mysql2 dir> <port> <CA> <audit log> <token 1> <token 2> <token *:ro> <expired token 1>
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const [modDir, port, caPath, auditPath, T1, T2, TRO, EXPIRED] = process.argv.slice(2);
const mysql = createRequire(path.join(modDir, 'x.js'))('mysql2/promise');
const ca = readFileSync(caPath);

let pass = 0, fail = 0;
const ok = (name) => { pass++; console.log(`  ok    ${name}`); };
const bad = (name, detail) => { fail++; console.log(`  FAIL  ${name}\n        ${detail}`); };
const check = (name, expected, actual) => {
  const e = JSON.stringify(expected), a = JSON.stringify(actual);
  e === a ? ok(name) : bad(name, `expected ${e}, got ${a}`);
};

function connect(user, token) {
  const connectAttributes = token === undefined ? {} : { tg_tenant: token };
  return mysql.createConnection({
    host: '127.0.0.1', port: Number(port), user, password: 'app-test-pw', database: 'app',
    ssl: { ca }, connectAttributes,
  });
}
async function tenants(conn) {
  const [rows] = await conn.query('SELECT DISTINCT tenant_id AS t FROM orders ORDER BY t');
  return rows.map((r) => Number(r.t));
}
/** The error message of a failing promise, or 'no error'. */
async function error(p) {
  try { await p; return 'no error'; } catch (e) { return e.message; }
}
const has = (name, msg, part) => (msg.includes(part) ? ok(name) : bad(name, `expected "${part}" in: ${msg}`));

console.log('Connection attribute (tg_tenant):');
{
  const c = await connect('app', T1);
  check('a token in the attribute binds at login, with no SET', [1], await tenants(c));
  await c.query(`SET @__tenant = '${T2}'`);
  check('a SET may still switch tenants', [2], await tenants(c));
  await c.reset();
  check('reset returns to the tenant from the attribute', [1], await tenants(c));
  const [rows] = await c.execute('SELECT DISTINCT tenant_id AS t FROM orders WHERE id > ?', [0]);
  check('prepared statements are bound too', [1], rows.map((r) => Number(r.t)));
  await c.end();
}
{
  const c = await connect('app', TRO);
  const seen = await tenants(c);
  check('a platform token (*:ro) in the attribute reads every tenant', true, seen.length > 1);
  has('and may not write', await error(c.query('UPDATE orders SET paid = paid')), 'tenant-guard');
  await c.end();
}
has('a tampered token refuses the login', await error(connect('app', T1.slice(0, -2) + 'AA')), 'bad_token');
has('an expired token refuses the login', await error(connect('app', EXPIRED)), 'expired_token');
has('an empty attribute refuses the login', await error(connect('app', '')), 'bad_token');
{
  const c = await connect('app');
  has('without the attribute, the session starts unbound', await error(tenants(c)), 'no tenant is bound');
  await c.end();
}

console.log('User mapping (shop2 is pinned to tenant 2):');
{
  const c = await connect('shop2');
  check('the login is bound to its tenant', [2], await tenants(c));
  has('a token for another tenant is refused', await error(c.query(`SET @__tenant = '${T1}'`)), 'pinned_login');
  check('and the session stays on its tenant', [2], await tenants(c));
  await c.query(`SET @__tenant = '${T2}'`);
  ok('a token for its own tenant is accepted');
  await c.reset();
  check('reset keeps the pinned tenant', [2], await tenants(c));
  await c.end();
}
has('an attribute for another tenant refuses the login', await error(connect('shop2', T1)), 'pinned_login');
{
  const c = await connect('shop2', T2);
  check('an attribute for its own tenant is accepted', [2], await tenants(c));
  await c.end();
}

console.log('COM_CHANGE_USER:');
{
  // Not supported (a pool would use it to switch logins): refused with 1047,
  // and the session goes on as it was.
  const c = await connect('app', T1);
  const timeout = new Promise((_, no) => setTimeout(() => no(new Error('no answer within 5 s')), 5000));
  has('COM_CHANGE_USER is refused', await error(Promise.race([c.changeUser({ user: 'shop2', password: 'app-test-pw' }), timeout])), 'is not supported');
  check('the session keeps its tenant after the refusal', [1], await tenants(c));
  await c.end();
}

console.log('Audit log:');
// The writer thread flushes when it has caught up.
await new Promise((r) => setTimeout(r, 300));
const lines = readFileSync(auditPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const at = lines.filter((l) => l.command === 'connect');
check('attribute binds are audited at connect', true,
  at.some((l) => l.decision === 'bind' && l.detail === 'connection_attribute' && l.tenant === '1'));
check('pinned logins are audited with their actor', true,
  at.some((l) => l.decision === 'bind' && l.detail === 'pinned_user' && l.tenant === '2' && l.actor === 'service:shop2'));
check('refused logins are audited', true,
  at.some((l) => l.decision === 'bind_failed' && (l.detail || '').startsWith('pinned_login')));
check('no token is written to the audit log', false, readFileSync(auditPath, 'utf8').includes(T1));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
