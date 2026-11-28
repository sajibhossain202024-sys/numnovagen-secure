'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../src/server');
const { openDb } = require('../src/db');
const { migrate } = require('../scripts/migrate');
const { createSuperAdmin } = require('../src/users');

/*
 * These tests need a DISPOSABLE PostgreSQL database (a local one, or a throw-away Neon branch).
 *   TEST_DATABASE_URL=postgres://user:pass@localhost:5432/scratch npm test
 * They run inside a temporary schema that is dropped afterwards. They deliberately ignore
 * DATABASE_URL so a test run can never touch production data.
 */
const TEST_URL = process.env.TEST_DATABASE_URL;
const SKIP = TEST_URL ? false : 'Set TEST_DATABASE_URL to a disposable PostgreSQL database to run these tests.';

const SUPER = { username: 'owner_one', password: 'Sup3r-Secret-Passw0rd' };
let base, server, db, admin_pool, schema, searchPath, cfgForApp;

class Client {
  constructor() { this.cookie = ''; }
  async req(method, url, body, headers = {}) {
    const res = await fetch(base + url, {
      method, redirect: 'manual',
      headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(this.cookie ? { Cookie: this.cookie } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const set = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    if (set.length) { const c = set[0].split(';')[0]; this.cookie = c.endsWith('=') ? '' : c; }
    const text = await res.text();
    let data = null; try { data = JSON.parse(text); } catch { /* html */ }
    return { status: res.status, data, text, headers: res.headers, setCookie: set };
  }
  async login(u, p) { return this.req('POST', '/api/auth/login', { username: u, password: p }); }
}

const startApp = async () => {
  const app = createApp({ cfg: cfgForApp, db: openDb(TEST_URL, { max: 4, options: searchPath }) });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  return { ...app, base: `http://127.0.0.1:${app.server.address().port}` };
};

test.before(async () => {
  if (SKIP) return;
  schema = 'nn_test_' + crypto.randomBytes(6).toString('hex');
  searchPath = `-c search_path=${schema}`;
  admin_pool = openDb(TEST_URL, { max: 1 });
  await admin_pool.query(`CREATE SCHEMA ${schema}`);
  const d = openDb(TEST_URL, { max: 1, options: searchPath });
  await migrate(d);
  await createSuperAdmin(d, SUPER.username, SUPER.password);
  await d.end();
  cfgForApp = { cookieSecure: false, trustProxy: false, cookieName: 'nn_sid', sessionHours: 1 };
  const app = await startApp();
  server = app.server; db = app.db; base = app.base;
});
test.after(async () => {
  if (SKIP) return;
  await new Promise((r) => server.close(r));
  await db.end();
  await admin_pool.query(`DROP SCHEMA ${schema} CASCADE`);
  await admin_pool.end();
});

const admin = new Client();

test('unauthenticated visitors are kept out', { skip: SKIP }, async () => {
  const c = new Client();
  assert.equal((await c.req('GET', '/api/admin/users')).status, 401);
  assert.equal((await c.req('GET', '/api/admin/stats')).status, 401);
  const a = await c.req('GET', '/admin'); assert.equal(a.status, 302); assert.equal(a.headers.get('location'), '/login');
  const g = await c.req('GET', '/app'); assert.equal(g.status, 302); assert.equal(g.headers.get('location'), '/login');
  assert.equal((await c.req('GET', '/admin/admin.js')).status, 302);
  assert.equal((await c.req('GET', '/login')).status, 200);
});

test('login: generic errors, secure cookie flags, role returned', { skip: SKIP }, async () => {
  const c = new Client();
  const bad1 = await c.login(SUPER.username, 'wrong-password-123');
  const bad2 = await c.login('nobody_here', 'wrong-password-123');
  assert.equal(bad1.status, 401); assert.equal(bad2.status, 401);
  assert.equal(bad1.data.error, bad2.data.error);
  const ok = await admin.login(SUPER.username, SUPER.password);
  assert.equal(ok.status, 200); assert.equal(ok.data.role, 'superadmin');
  const sc = ok.setCookie[0];
  assert.match(sc, /HttpOnly/); assert.match(sc, /SameSite=Strict/); assert.match(sc, /Path=\//);
  assert.equal((await admin.req('GET', '/auth/x')).status, 404);
  assert.equal((await admin.req('GET', '/api/auth/me')).data.role, 'superadmin');
  const page = await admin.req('GET', '/admin'); assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
});

test('passwords are stored only as scrypt hashes', { skip: SKIP }, async () => {
  const row = (await db.query("SELECT password_hash FROM users WHERE role='superadmin'")).rows[0];
  assert.match(row.password_hash, /^scrypt\$32768\$8\$1\$/);
  assert.ok(!row.password_hash.includes(SUPER.password));
});

test('validation and duplicate protection', { skip: SKIP }, async () => {
  assert.equal((await admin.req('POST', '/api/admin/users', { username: 'ab', password: 'Passw0rd-long1' })).status, 400);
  assert.equal((await admin.req('POST', '/api/admin/users', { username: 'good_user', password: 'short1' })).status, 400);
  assert.equal((await admin.req('POST', '/api/admin/users', { username: 'good_user', password: 'onlyletterslong' })).status, 400);
  assert.equal((await admin.req('POST', '/api/admin/users', { username: 'admin', password: 'Passw0rd-long1' })).status, 400);
  assert.equal((await admin.req('POST', '/api/admin/users', { username: 'u1', password: 'Passw0rd-long1', role: 'superadmin' })).status, 400);
  const a = await admin.req('POST', '/api/admin/users', { username: 'Alice', password: 'Violet-Pass-2026' });
  assert.equal(a.status, 201);
  assert.equal(a.data.user.password_hash, undefined);
  const dup = await admin.req('POST', '/api/admin/users', { username: 'aLiCe', password: 'Another-Pass-2026' });
  assert.equal(dup.status, 409); assert.equal(dup.data.code, 'USERNAME_TAKEN');
});

test('regular users can use the generator but never the admin area', { skip: SKIP }, async () => {
  const u = new Client();
  const r = await u.login('alice', 'Violet-Pass-2026');
  assert.equal(r.status, 200); assert.equal(r.data.role, 'user');
  const app = await u.req('GET', '/app');
  assert.equal(app.status, 200);
  assert.match(app.text, /NumNova Generator/); assert.match(app.text, /\/static\/appbar\.js/);
  assert.equal((await u.req('GET', '/admin')).status, 403);
  assert.equal((await u.req('GET', '/admin/admin.js')).status, 403);
  assert.equal((await u.req('GET', '/admin/admin.css')).status, 403);
  for (const [m, url, body] of [['GET', '/api/admin/users'], ['GET', '/api/admin/stats'], ['GET', '/api/admin/audit'],
    ['POST', '/api/admin/users', { username: 'sneaky', password: 'Passw0rd-long1' }], ['PATCH', '/api/admin/users/1', { status: 'blocked' }], ['DELETE', '/api/admin/users/1']]) {
    assert.equal((await u.req(m, url, body)).status, 403, `${m} ${url}`);
  }
  assert.equal((await u.req('GET', '/login')).status, 302);
});

test('the 10-user limit is enforced (API and raw database)', { skip: SKIP }, async () => {
  for (let i = 2; i <= 10; i++) {
    const r = await admin.req('POST', '/api/admin/users', { username: `user${i}`, password: `Passw0rd-long-${i}` });
    assert.equal(r.status, 201, `user${i}`);
  }
  const stats = (await admin.req('GET', '/api/admin/stats')).data;
  assert.deepEqual(stats, { max: 10, total: 10, active: 10, blocked: 0, remaining: 0 });
  const eleventh = await admin.req('POST', '/api/admin/users', { username: 'user11', password: 'Passw0rd-long-11' });
  assert.equal(eleventh.status, 409); assert.equal(eleventh.data.code, 'USER_LIMIT');

  // bypass the API entirely: the database itself must refuse
  const raw = openDb(TEST_URL, { max: 1, options: searchPath });
  try {
    await assert.rejects(raw.query("INSERT INTO users(username,password_hash,role) VALUES ('rawuser','x','user')"), /USER_LIMIT_REACHED/);
    await assert.rejects(raw.query("INSERT INTO users(username,password_hash,role) VALUES ('second_boss','x','superadmin')"), /one_superadmin/);
    await assert.rejects(raw.query("UPDATE users SET role='superadmin' WHERE username='user2'"), /ROLE_IMMUTABLE/);
    await assert.rejects(raw.query("UPDATE users SET role='user' WHERE role='superadmin'"), /ROLE_IMMUTABLE/);
    await assert.rejects(raw.query("DELETE FROM users WHERE role='superadmin'"), /SUPERADMIN_PROTECTED/);
    await assert.rejects(raw.query("UPDATE users SET status='blocked' WHERE role='superadmin'"), /SUPERADMIN_PROTECTED/);
  } finally { await raw.end(); }
});

test('block, unblock and password change take effect immediately', { skip: SKIP }, async () => {
  const id = (await admin.req('GET', '/api/admin/users')).data.users.find((x) => x.username === 'user2').id;
  const u = new Client();
  assert.equal((await u.login('user2', 'Passw0rd-long-2')).status, 200);
  assert.equal((await u.req('GET', '/api/auth/me')).status, 200);

  assert.equal((await admin.req('PATCH', `/api/admin/users/${id}`, { status: 'blocked' })).status, 200);
  assert.equal((await u.req('GET', '/api/auth/me')).status, 401);              // session killed
  const fresh = new Client();
  assert.equal((await fresh.login('user2', 'wrong-password-12')).status, 401);
  const blocked = await fresh.login('user2', 'Passw0rd-long-2');
  assert.equal(blocked.status, 403);
  assert.equal((await admin.req('GET', '/api/admin/stats')).data.blocked, 1);

  await admin.req('PATCH', `/api/admin/users/${id}`, { status: 'active' });
  assert.equal((await fresh.login('user2', 'Passw0rd-long-2')).status, 200);

  await admin.req('PATCH', `/api/admin/users/${id}`, { password: 'Brand-New-Pass-77' });
  assert.equal((await fresh.req('GET', '/api/auth/me')).status, 401);          // signed out by password change
  assert.equal((await new Client().login('user2', 'Passw0rd-long-2')).status, 401);
  assert.equal((await new Client().login('user2', 'Brand-New-Pass-77')).status, 200);

  const re = await admin.req('PATCH', `/api/admin/users/${id}`, { username: 'user3' });
  assert.equal(re.status, 409);
});

test('delete frees a slot; the super admin cannot be touched through the API', { skip: SKIP }, async () => {
  const users = (await admin.req('GET', '/api/admin/users')).data.users;
  const victim = users.find((x) => x.username === 'user5');
  const v = new Client(); await v.login('user5', 'Passw0rd-long-5');
  assert.equal((await admin.req('DELETE', `/api/admin/users/${victim.id}`)).status, 200);
  assert.equal((await v.req('GET', '/api/auth/me')).status, 401);
  assert.equal((await admin.req('GET', '/api/admin/stats')).data.remaining, 1);
  assert.equal((await admin.req('POST', '/api/admin/users', { username: 'replacement', password: 'Passw0rd-long-r' })).status, 201);
  const superId = (await db.query("SELECT id FROM users WHERE role='superadmin'")).rows[0].id;
  assert.equal((await admin.req('PATCH', `/api/admin/users/${superId}`, { status: 'blocked' })).status, 404);
  assert.equal((await admin.req('DELETE', `/api/admin/users/${superId}`)).status, 404);
});

test('CSRF and content-type protections', { skip: SKIP }, async () => {
  const evil = await admin.req('POST', '/api/admin/users', { username: 'csrfuser', password: 'Passw0rd-long-c' }, { Origin: 'https://evil.example' });
  assert.equal(evil.status, 403);
  const cross = await admin.req('POST', '/api/admin/users', { username: 'csrfuser', password: 'Passw0rd-long-c' }, { 'Sec-Fetch-Site': 'cross-site' });
  assert.equal(cross.status, 403);
  const res = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' });
  assert.equal(res.status, 415);
});

test('brute force is rate limited, then logout works', { skip: SKIP }, async () => {
  const c = new Client();
  for (let i = 0; i < 5; i++) assert.equal((await c.login('ratelimit_me', 'nope-nope-123')).status, 401);
  const blocked = await c.login('ratelimit_me', 'nope-nope-123');
  assert.equal(blocked.status, 429); assert.ok(blocked.headers.get('retry-after'));
  assert.equal((await admin.req('POST', '/api/auth/logout', {})).status, 200);
  assert.equal((await admin.req('GET', '/api/auth/me')).status, 401);
});

/* ---------------- PostgreSQL-specific behaviour ---------------- */

test('sessions survive a server restart (persistent storage)', { skip: SKIP }, async () => {
  const c = new Client();
  assert.equal((await c.login('user10', 'Passw0rd-long-10')).status, 200);
  const cookie = c.cookie;
  const app2 = await startApp();                       // a brand-new process-equivalent on the same database
  try {
    const res = await fetch(app2.base + '/api/auth/me', { headers: { Cookie: cookie } });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).username, 'user10');
  } finally { await new Promise((r) => app2.server.close(r)); await app2.db.end(); }
});

test('users and timestamps are returned in the same JSON shape as before', { skip: SKIP }, async () => {
  assert.equal((await admin.login(SUPER.username, SUPER.password)).status, 200);   // the previous test logged out
  const { users } = (await admin.req('GET', '/api/admin/users')).data;
  const u = users[0];
  assert.deepEqual(Object.keys(u).sort(), ['created_at', 'id', 'last_login_at', 'status', 'username']);
  assert.equal(typeof u.id, 'number');
  assert.match(u.created_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  const ev = (await admin.req('GET', '/api/admin/audit')).data.events;
  assert.ok(ev.length > 0); assert.match(ev[0].at, /^\d{4}-\d\d-\d\dT/);
});

test('concurrent inserts cannot exceed the 10-user limit', { skip: SKIP }, async () => {
  const sa = admin_pool;                                // fresh schema so the count starts at zero
  const s2 = 'nn_test_' + crypto.randomBytes(6).toString('hex');
  await sa.query(`CREATE SCHEMA ${s2}`);
  const pool = openDb(TEST_URL, { max: 8, options: `-c search_path=${s2}` });
  try {
    await migrate(pool);
    const results = await Promise.allSettled(Array.from({ length: 16 }, (_, i) =>
      pool.query("INSERT INTO users(username,password_hash,role) VALUES ($1,'x','user')", [`racer${String(i).padStart(2, '0')}`])));
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 10);
    assert.equal(Number((await pool.query("SELECT COUNT(*) n FROM users")).rows[0].n), 10);
  } finally { await pool.end(); await sa.query(`DROP SCHEMA ${s2} CASCADE`); }
});

test('migrations are idempotent', { skip: SKIP }, async () => {
  const pool = openDb(TEST_URL, { max: 1, options: searchPath });
  try {
    assert.deepEqual(await migrate(pool), []);
    assert.equal((await pool.query('SELECT name FROM schema_migrations')).rows[0].name, '001_init.sql');
  } finally { await pool.end(); }
});

test('SQLite import keeps ids, hashes and passwords; dry run changes nothing; no double import', { skip: SKIP }, async () => {
  const { DatabaseSync } = require('node:sqlite');
  const { importSqlite } = require('../scripts/migrate-sqlite-to-postgres');
  const sec = require('../src/security');
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'nn-sqlite-')), 'old.db');
  const lite = new DatabaseSync(file);
  lite.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
    role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_login_at TEXT);
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT, action TEXT NOT NULL, target TEXT, ip TEXT);`);
  const hashA = await sec.hashPassword('Legacy-Pass-1234'), hashB = await sec.hashPassword('Legacy-Pass-5678');
  const ins = lite.prepare('INSERT INTO users(id,username,password_hash,role,status,created_at,updated_at,last_login_at) VALUES (?,?,?,?,?,?,?,?)');
  ins.run(1, 'boss', hashA, 'superadmin', 'active', '2026-01-01T10:00:00.000Z', '2026-01-01T10:00:00.000Z', '2026-02-01T08:30:00.000Z');
  ins.run(4, 'Zed', hashB, 'user', 'blocked', '2026-01-02T10:00:00.000Z', '2026-01-03T10:00:00.000Z', null);
  lite.prepare('INSERT INTO audit_log(id,at,actor,action,target,ip) VALUES (7,?,?,?,?,?)').run('2026-01-02T10:00:01.000Z', 'boss', 'user.create', 'Zed', '1.2.3.4');
  lite.close();

  const s3 = 'nn_test_' + crypto.randomBytes(6).toString('hex');
  await admin_pool.query(`CREATE SCHEMA ${s3}`);
  const pool = openDb(TEST_URL, { max: 2, options: `-c search_path=${s3}` });
  const quiet = () => {};
  try {
    const dry = await importSqlite(pool, file, { apply: false, log: quiet });
    assert.equal(dry.applied, false);
    assert.equal(Number((await pool.query('SELECT COUNT(*) n FROM users')).rows[0].n), 0);

    assert.equal((await importSqlite(pool, file, { apply: true, log: quiet })).users, 2);
    const rows = (await pool.query('SELECT id, username, password_hash, role, status, last_login_at FROM users ORDER BY id')).rows;
    assert.deepEqual(rows.map((r) => [r.id, r.username, r.role, r.status]), [[1, 'boss', 'superadmin', 'active'], [4, 'Zed', 'user', 'blocked']]);
    assert.equal(rows[0].password_hash, hashA);                                   // byte-identical hash
    assert.equal(rows[0].last_login_at.toISOString(), '2026-02-01T08:30:00.000Z');
    assert.ok(await sec.verifyPassword('Legacy-Pass-1234', rows[0].password_hash)); // old password still works
    assert.ok(!(await sec.verifyPassword('wrong-password-1', rows[0].password_hash)));

    // new rows continue after the highest imported id
    const nu = (await pool.query("INSERT INTO users(username,password_hash,role) VALUES ('fresh','x','user') RETURNING id")).rows[0].id;
    assert.ok(nu > 4);
    const na = (await pool.query("INSERT INTO audit_log(action) VALUES ('t') RETURNING id")).rows[0].id;
    assert.ok(na > 7);

    await assert.rejects(importSqlite(pool, file, { apply: true, log: quiet }), /already contains/);   // no double import
  } finally { await pool.end(); await admin_pool.query(`DROP SCHEMA ${s3} CASCADE`); }
});
