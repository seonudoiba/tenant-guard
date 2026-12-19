// Config reload against the running proxy (run.sh's, on <port>): edits its
// config file, asks for a reload with POST /reload on the admin endpoint, and
// checks that an open connection follows the new config from its next
// statement, prepared statements included. Restores the config at the end.
// Test-only credentials.
// Usage: node reload.mjs <mysql2 dir> <port> <admin port> <CA> <config> <tenant-guard binary>
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

const [modDir, port, adminPort, caPath, configPath, tg] = process.argv.slice(2);
const mysql = createRequire(path.join(modDir, 'x.js'))('mysql2/promise');
const ca = readFileSync(caPath);
const dir = path.dirname(configPath);
const original = readFileSync(configPath, 'utf8');
const keyPath = path.join(dir, 'secrets', 'token.key');
const originalKey = readFileSync(keyPath, 'utf8');

let pass = 0, fail = 0;
const ok = (name) => { pass++; console.log(`  ok    ${name}`); };
const bad = (name, detail) => { fail++; console.log(`  FAIL  ${name}\n        ${detail}`); };
const check = (name, expected, actual) => {
  const e = JSON.stringify(expected), a = JSON.stringify(actual);
  e === a ? ok(name) : bad(name, `expected ${e}, got ${a}`);
};
const has = (name, text, part) => (text.includes(part) ? ok(name) : bad(name, `expected "${part}" in: ${text}`));

const sign = (tenant) => execFileSync(tg, ['-c', configPath, 'token', 'sign', '--tenant', tenant], { encoding: 'utf8' }).trim();
const connect = (user = 'app') => mysql.createConnection({
  host: '127.0.0.1', port: Number(port), user, password: 'app-test-pw', database: 'app', ssl: { ca },
});
async function reload() {
  const r = await fetch(`http://127.0.0.1:${adminPort}/reload`, { method: 'POST' });
  return { status: r.status, body: await r.text() };
}
async function metric(name) {
  const text = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
  const line = text.split('\n').find((l) => l.startsWith(name + ' '));
  return line ? Number(line.split(' ')[1]) : null;
}
/** The error message of a failing promise, or 'no error'. */
async function error(p) {
  try { await p; return 'no error'; } catch (e) { return e.message; }
}
const edit = (from, to) => {
  const s = readFileSync(configPath, 'utf8');
  if (!s.includes(from)) throw new Error(`config has no "${from}"`);
  writeFileSync(configPath, s.replace(from, to));
};
const countries = async (c) => (await c.query('SELECT COUNT(*) AS n FROM countries'))[0][0].n > 0;

const T1 = sign('1');
const c = await connect();
await c.query(`SET @__tenant = '${T1}'`);
const gen0 = await metric('tg_config_generation');
check('a global table is readable before the reload', true, await countries(c));
const [rows] = await c.execute('SELECT name FROM countries WHERE code = ?', ['NG']);
check('and through a prepared statement', 1, rows.length);

console.log('Registry change (countries moves to deny):');
edit('global = ["countries"]', 'global = []');
edit('deny = ["platform_users"]', 'deny = ["platform_users", "countries"]');
let r = await reload();
check('POST /reload succeeds', 200, r.status);
has('and reports the new generation', r.body, `generation ${gen0 + 1}`);
has('the open connection is refused from its next statement', await error(countries(c)), 'tenant-guard');
has('so is the statement prepared before the reload', await error(c.execute('SELECT name FROM countries WHERE code = ?', ['NG'])), 'tenant-guard');
check('the connection keeps its tenant', true, (await c.query('SELECT COUNT(*) AS n FROM orders'))[0][0].n >= 0);

console.log('Mode change (observe):');
edit('mode = "enforce"', 'mode = "observe"');
r = await reload();
check('reload', 200, r.status);
check('observe mode lets the denied table through on the same connection', true, await countries(c));
edit('mode = "observe"', 'mode = "enforce"');
await reload();

console.log('A config that does not load:');
writeFileSync(configPath, readFileSync(configPath, 'utf8').replace('tenant = ["orders",', 'tenant = ["countries", "orders",'));
const genBefore = await metric('tg_config_generation');
r = await reload();
check('is refused', 500, r.status);
has('with the reason', r.body, 'countries');
check('the generation is unchanged', genBefore, await metric('tg_config_generation'));
check('the failure is counted', 1, await metric('tg_config_reloads_total{result="failed"}'));
has('and the running config still applies', await error(countries(c)), 'tenant-guard');
edit('tenant = ["countries", "orders",', 'tenant = ["orders",');

console.log('Users:');
has('an unknown user cannot log in', await error(connect('newuser')), 'Access denied');
const appHash = original.match(/name = "app"\ncaching_sha2_hash = "([^"]+)"/)[1];
writeFileSync(configPath, readFileSync(configPath, 'utf8') + `\n[[frontend.users]]\nname = "newuser"\ncaching_sha2_hash = "${appHash}"\n`);
r = await reload();
has('reload reports the users', r.body, 'users');
const nu = await connect('newuser');
ok('a user added by a reload can log in');

console.log('Token key rotation:');
writeFileSync(path.join(dir, 'secrets', 'token-old.key'), originalKey);
writeFileSync(keyPath, 'rotated-key-for-the-reload-test-0123456789abcdef\n');
edit('secret_file = "secrets/token.key"', 'secret_file = "secrets/token.key"\nprevious_secret_file = "secrets/token-old.key"');
r = await reload();
check('reload with a new key and the old one as previous', 200, r.status);
await nu.query(`SET @__tenant = '${T1}'`);
ok('a token signed with the old key still binds');
const T1new = sign('1');
await nu.query(`SET @__tenant = '${T1new}'`);
ok('a token signed with the new key binds');
edit('\nprevious_secret_file = "secrets/token-old.key"', '');
await reload();
has('without the previous key, an old token is refused', await error(nu.query(`SET @__tenant = '${T1}'`)), 'bad_token');

console.log('Settings that need a restart:');
writeFileSync(configPath, readFileSync(configPath, 'utf8') + '\n[limits]\nplan_cache_mb = 32\n');
r = await reload();
check('reload still succeeds', 200, r.status);
has('and names what was not applied', r.body, 'not applied until a restart: limits');

console.log('The CLI:');
const out = execFileSync(tg, ['-c', configPath, 'reload'], { encoding: 'utf8' });
has('tenant-guard reload asks the running proxy', out, 'config reloaded');

// Back to the config run.sh started with.
writeFileSync(configPath, original);
copyFileSync(path.join(dir, 'secrets', 'token-old.key'), keyPath);
r = await reload();
check('the original config reloads', 200, r.status);
check('reloads are counted', true, (await metric('tg_config_reloads_total{result="ok"}')) >= 8);
await nu.end();
await c.end();

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
