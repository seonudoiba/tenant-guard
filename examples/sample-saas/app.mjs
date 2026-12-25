// A small multi-tenant project tracker. Its queries never mention tenant_id:
// each request binds its tenant on the connection it uses, and tenant-guard
// adds the filter (or refuses the statement).
//
// "Login" is a header, X-User: <email>, to keep the sample short. A real app
// would take the user from its session; what matters is where the tenant comes
// from: the server, never the request.
//
//   GET  /projects                     the tenant's projects
//   POST /projects          {"name"}    create one
//   GET  /projects/:id/tasks           its tasks (another tenant's project: 404)
//   POST /projects/:id/tasks {"title"}  add one (another tenant's project: 404)
//   GET  /admin/stats                  platform job (*:ro): rows per tenant
//
// Environment: DB_HOST, DB_PORT, DB_USER, DB_PASSWORD (the proxy and the app's
// login to it), TOKEN_KEY_FILE, PLATFORM_KEY_FILE, PORT (default 8080).
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import mysql from 'mysql2/promise';

const env = (k, d) => process.env[k] ?? d ?? (() => { throw new Error(`${k} is not set`); })();
const key = (file) => Buffer.from(readFileSync(file, 'latin1').trim(), 'latin1');
const TOKEN_KEY = key(env('TOKEN_KEY_FILE'));
const PLATFORM_KEY = key(env('PLATFORM_KEY_FILE'));

// tenant-guard token v1 (docs/book/src/token-format.md), valid for a minute:
// long enough for one request.
function token(tenant, keyBytes, actor) {
  const b64 = (s) => Buffer.from(s).toString('base64url');
  const payload = ['v1', b64(String(tenant)), b64(actor), Math.floor(Date.now() / 1000) + 60, b64(randomBytes(12))].join('.');
  return `${payload}.${createHmac('sha256', keyBytes).update(payload).digest('base64url')}`;
}

const pool = mysql.createPool({
  host: env('DB_HOST'), port: Number(env('DB_PORT', '3307')), user: env('DB_USER'), password: env('DB_PASSWORD'),
  // caching_sha2_password without TLS: mysql2 asks the proxy for its RSA key.
  database: 'saas', connectionLimit: 5,
});

// Runs `work` on one pooled connection bound to `tenant`. The binding stays on
// the connection, so each request binds again before its first statement.
async function as(tenant, actor, work, keyBytes = TOKEN_KEY) {
  const conn = await pool.getConnection();
  try {
    await conn.query('SET @__tenant = ?', [token(tenant, keyBytes, actor)]);
    return await work(conn);
  } finally {
    conn.release();
  }
}

// Which tenant a user belongs to: a read across tenants, so a platform (*:ro)
// session, with an actor that [policy] platform_actors expects.
async function tenantOf(email) {
  const [rows] = await as('*:ro', 'job:login', (c) => c.execute('SELECT tenant_id FROM users WHERE email = ?', [email]), PLATFORM_KEY);
  return rows[0]?.tenant_id;
}

const routes = [
  ['GET', /^\/projects$/, (c) => c.query('SELECT id, name FROM projects ORDER BY id').then(([r]) => r)],
  ['POST', /^\/projects$/, async (c, _m, body) => {
    const [r] = await c.execute('INSERT INTO projects (name) VALUES (?)', [String(body.name ?? '')]);
    return { id: r.insertId };
  }],
  ['GET', /^\/projects\/(\d+)\/tasks$/, async (c, m) => {
    const [p] = await c.execute('SELECT id FROM projects WHERE id = ?', [Number(m[1])]);
    if (!p.length) return 404;
    const [r] = await c.execute('SELECT id, title, done FROM tasks WHERE project_id = ? ORDER BY id', [Number(m[1])]);
    return r;
  }],
  ['POST', /^\/projects\/(\d+)\/tasks$/, async (c, m, body) => {
    try {
      const [r] = await c.execute('INSERT INTO tasks (project_id, title) VALUES (?, ?)', [Number(m[1]), String(body.title ?? '')]);
      return { id: r.insertId };
    } catch (e) {
      // The proxy checked the project against the tenant before the insert.
      if (e.message.includes('tenant-guard: tenant_mismatch')) return 404;
      throw e;
    }
  }],
];

async function handle(req, res) {
  const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body) + '\n'); };
  const url = new URL(req.url, 'http://x');
  let raw = '';
  for await (const chunk of req) raw += chunk;
  const body = raw ? JSON.parse(raw) : {};

  if (req.method === 'GET' && url.pathname === '/admin/stats') {
    const rows = await as('*:ro', 'job:stats', (c) => c.query(
      'SELECT t.name, (SELECT COUNT(*) FROM projects p WHERE p.tenant_id = t.id) AS projects FROM tenants t ORDER BY t.id',
    ).then(([r]) => r), PLATFORM_KEY);
    return send(200, rows);
  }
  const email = req.headers['x-user'];
  const tenant = email && await tenantOf(String(email));
  if (!tenant) return send(401, { error: 'unknown user' });
  for (const [method, re, fn] of routes) {
    const m = url.pathname.match(re);
    if (m && req.method === method) {
      const out = await as(tenant, `user:${email}`, (c) => fn(c, m, body));
      return typeof out === 'number' ? send(out, { error: 'not found' }) : send(200, out);
    }
  }
  send(404, { error: 'no such route' });
}

http.createServer((req, res) => handle(req, res).catch((e) => {
  console.error(e);
  res.writeHead(500, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: e.message }) + '\n');
})).listen(Number(env('PORT', '8080')), () => console.log(`sample-saas on :${env('PORT', '8080')}`));
