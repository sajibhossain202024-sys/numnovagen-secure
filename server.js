'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const baseConfig = require('./config');
const { openDb, MAX_USERS } = require('./db');
const { migrate } = require('../scripts/migrate');
const sec = require('./security');
const { audit } = require('./users');
const { DbFailureLimiter } = require('./ratelimit');

const { findRoot } = require('./paths');
const ROOT = findRoot();
const readFile = (f) => fs.readFileSync(path.join(ROOT, f));

const CSP_STRICT = "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
// The generator page ships its own inline script and styles, so it needs 'unsafe-inline'.
const CSP_APP = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

function httpError(status, message, extra) { return Object.assign(new Error(message), { status, extra }); }

function createApp({ db, cfg = baseConfig } = {}) {
  db = db || openDb(cfg.databaseUrl, { max: cfg.dbPoolMax });

  /* ---------- static assets (loaded once, served from a fixed whitelist) ---------- */
  const JS = 'text/javascript; charset=utf-8', CSS = 'text/css; charset=utf-8';
  const PUBLIC_FILES = {
    '/static/theme.css': [readFile('public/theme.css'), CSS],
    '/static/login.js': [readFile('public/login.js'), JS],
    '/static/appbar.css': [readFile('public/appbar.css'), CSS],
    '/static/appbar.js': [readFile('public/appbar.js'), JS]
  };
  const ADMIN_FILES = {
    '/admin/admin.css': [readFile('private/admin.css'), CSS],
    '/admin/admin.js': [readFile('private/admin.js'), JS]
  };
  const LOGIN_HTML = readFile('public/login.html');
  const ADMIN_HTML = readFile('private/admin.html');
  const APP_HTML = Buffer.from(
    readFile('private/generator.html').toString('utf8').replace(
      '</body>',
      '<link rel="stylesheet" href="/static/appbar.css"><script src="/static/appbar.js" defer></script></body>'
    )
  );

  /* ---------- SQL (all parameterised; never string-built from user input) ---------- */
  const Q = {
    sessionLookup: 'SELECT s.token_hash, u.id AS uid, u.username, u.role, u.status FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > $2',
    sessionInsert: 'INSERT INTO sessions(token_hash, user_id, expires_at, ip) VALUES ($1,$2,$3,$4)',
    sessionDelete: 'DELETE FROM sessions WHERE token_hash = $1',
    sessionsOfUser: 'DELETE FROM sessions WHERE user_id = $1',
    sessionsExpired: 'DELETE FROM sessions WHERE expires_at <= $1',
    userByName: 'SELECT id, username, password_hash, role, status FROM users WHERE lower(username) = lower($1)',
    touchLogin: 'UPDATE users SET last_login_at = now() WHERE id = $1',
    listUsers: "SELECT id, username, status, created_at, last_login_at FROM users WHERE role = 'user' ORDER BY id",
    userById: "SELECT id, username, status, created_at, last_login_at FROM users WHERE id = $1 AND role = 'user'",
    stats: "SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE status = 'active') AS active, COUNT(*) FILTER (WHERE status = 'blocked') AS blocked FROM users WHERE role = 'user'",
    audit: 'SELECT at, actor, action, target FROM audit_log ORDER BY id DESC LIMIT 25'
  };
  const one = async (sql, params) => (await db.query(sql, params)).rows[0];
  const all = async (sql, params) => (await db.query(sql, params)).rows;
  const run = (sql, params) => db.query(sql, params);

  // Brute-force counters are stored in PostgreSQL so they are shared by every serverless instance.
  const loginFailures = new DbFailureLimiter(db, 'user', 5, 15 * 60 * 1000);   // per IP + username
  const ipFailures = new DbFailureLimiter(db, 'ip', 30, 15 * 60 * 1000);       // per IP

  // Housekeeping runs opportunistically (at most once a minute per instance) instead of on a timer,
  // because a serverless instance is frozen between requests and timers cannot be relied upon.
  let lastSweep = 0;
  async function maintenance() {
    const now = Date.now();
    if (now - lastSweep < 60_000) return;
    lastSweep = now;
    try {
      await run(Q.sessionsExpired, [now]);
      await run('DELETE FROM login_failures WHERE reset_at <= $1', [now]);
    } catch (e) { console.error('[db] housekeeping failed:', e.code || e.message); }
  }

  /* ---------- helpers ---------- */
  const baseHeaders = (extra = {}) => ({
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    ...(cfg.cookieSecure ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {}),
    ...extra
  });

  function send(res, status, body, headers = {}) {
    res.writeHead(status, baseHeaders({ 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store', ...headers }));
    res.end(body);
  }
  const json = (res, status, obj, headers) => send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  const redirect = (res, to) => { res.writeHead(302, baseHeaders({ Location: to, 'Cache-Control': 'no-store', 'Content-Length': 0 })); res.end(); };
  const page = (res, buf, csp) => send(res, 200, buf, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp });
  const asset = (res, [buf, type], cacheable) => send(res, 200, buf, { 'Content-Type': type, 'Cache-Control': cacheable ? 'public, max-age=300' : 'no-store' });
  const denyPage = (res, status, message) => send(res, status, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${message}</title><body style="font-family:system-ui;background:#05060a;color:#eef1f8;display:grid;place-items:center;height:100vh;margin:0"><div style="text-align:center"><h1>${message}</h1><p><a style="color:#ffd83a" href="/app">Back to the generator</a></p></div>`, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" });

  function clientIp(req) {
    if (cfg.trustProxy) {
      // Netlify sets this header itself and overwrites any client-supplied value.
      const nf = String(req.headers['x-nf-client-connection-ip'] || '').trim();
      if (nf) return nf.slice(0, 64);
      const xf = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      if (xf) return xf.slice(0, 64);
    }
    return req.socket.remoteAddress || 'unknown';
  }
  function expectedHost(req) {
    if (cfg.trustProxy && req.headers['x-forwarded-host']) return String(req.headers['x-forwarded-host']).split(',')[0].trim();
    return req.headers.host;
  }
  function parseCookies(header) {
    const out = {};
    for (const part of String(header || '').split(';')) {
      const i = part.indexOf('=');
      if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
    return out;
  }
  const cookieAttrs = () => `Path=/; HttpOnly; SameSite=Strict${cfg.cookieSecure ? '; Secure' : ''}`;

  function readJson(req, limit = 16 * 1024) {
    return new Promise((resolve, reject) => {
      if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) return reject(httpError(415, 'Content-Type must be application/json.'));
      const chunks = []; let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > limit) { reject(httpError(413, 'Request body too large.')); req.destroy(); return; }
        chunks.push(c);
      });
      req.on('end', () => {
        try {
          const v = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('bad');
          resolve(v);
        } catch { reject(httpError(400, 'Invalid JSON body.')); }
      });
      req.on('error', reject);
    });
  }

  /** Cookie -> session -> user. Role and status come from the database on every request. */
  async function sessionFrom(req) {
    const token = parseCookies(req.headers.cookie)[cfg.cookieName];
    if (!token || token.length > 100) return null;
    const row = await one(Q.sessionLookup, [sec.sha256(token), Date.now()]);
    if (!row) return null;
    if (row.status !== 'active') { await run(Q.sessionsOfUser, [row.uid]); return null; }
    return { tokenHash: row.token_hash, user: { id: row.uid, username: row.username, role: row.role } };
  }

  async function createSession(res, user, ip) {
    const token = sec.newToken();
    const expires = Date.now() + cfg.sessionHours * 3600 * 1000;
    await run(Q.sessionInsert, [sec.sha256(token), user.id, expires, ip]);
    res.setHeader('Set-Cookie', `${cfg.cookieName}=${token}; ${cookieAttrs()}; Max-Age=${cfg.sessionHours * 3600}`);
  }
  const clearCookie = (res) => res.setHeader('Set-Cookie', `${cfg.cookieName}=; ${cookieAttrs()}; Max-Age=0`);

  function mapDbError(e) {
    const m = String(e && e.message);
    if (m.includes('USER_LIMIT_REACHED')) return httpError(409, `User limit reached. A maximum of ${MAX_USERS} users is allowed.`, { code: 'USER_LIMIT' });
    if (e && e.code === '23505' && e.constraint === 'users_username_lower') return httpError(409, 'This username is already taken.', { code: 'USERNAME_TAKEN' });
    return e;
  }

  const ALLOWED_STATUS = new Set(['active', 'blocked']);
  const iso = (d) => (d == null ? null : new Date(d).toISOString());
  const publicUser = (u) => ({ id: Number(u.id), username: u.username, status: u.status, created_at: iso(u.created_at), last_login_at: iso(u.last_login_at) });

  /* ---------- API ---------- */
  async function login(req, res, ip) {
    const body = await readJson(req);
    const username = String(body.username ?? '').trim().slice(0, 64);
    const password = String(body.password ?? '').slice(0, 256);
    if (!username || !password) throw httpError(400, 'Enter your username and password.');

    await maintenance();
    const key = `${ip}|${username.toLowerCase()}`;
    const a = await loginFailures.check(key), b = await ipFailures.check(ip);
    if (!a.ok || !b.ok) {
      const retry = Math.max(a.retryAfter || 0, b.retryAfter || 0);
      return json(res, 429, { error: 'Too many failed attempts. Try again later.' }, { 'Retry-After': String(retry) });
    }

    const user = await one(Q.userByName, [username]);
    const valid = await sec.verifyPassword(password, user ? user.password_hash : await sec.dummyHash());
    if (!user || !valid) {
      await loginFailures.fail(key); await ipFailures.fail(ip);
      await audit(db, null, 'auth.login_failed', username.slice(0, 32), ip);
      return json(res, 401, { error: 'Invalid username or password.' });
    }
    if (user.status !== 'active') {
      await audit(db, user.username, 'auth.login_blocked', user.username, ip);
      return json(res, 403, { error: 'This account is blocked. Please contact the administrator.' });
    }
    await loginFailures.clear(key);
    await createSession(res, user, ip);
    await run(Q.touchLogin, [user.id]);
    await audit(db, user.username, 'auth.login', user.username, ip);
    return json(res, 200, { ok: true, username: user.username, role: user.role });
  }

  async function adminCreate(req, res, actor, ip) {
    const b = await readJson(req);
    const unknown = Object.keys(b).filter((k) => !['username', 'password', 'status'].includes(k));
    if (unknown.length) throw httpError(400, `Unknown field: ${unknown[0]}`);
    const u = sec.validateUsername(b.username);
    if (u.error) throw httpError(400, u.error);
    const pe = sec.validatePassword(b.password, u.value);
    if (pe) throw httpError(400, pe);
    const status = b.status === undefined ? 'active' : b.status;
    if (!ALLOWED_STATUS.has(status)) throw httpError(400, 'Status must be active or blocked.');
    const hash = await sec.hashPassword(b.password);
    let id;
    try {
      id = (await one("INSERT INTO users(username, password_hash, role, status) VALUES ($1,$2,'user',$3) RETURNING id", [u.value, hash, status])).id;
    } catch (e) { throw mapDbError(e); }
    await audit(db, actor.username, 'user.create', u.value, ip);
    return json(res, 201, { user: publicUser(await one(Q.userById, [id])) });
  }

  async function adminUpdate(req, res, actor, ip, id) {
    const target = await one(Q.userById, [id]);
    if (!target) throw httpError(404, 'User not found.');
    const b = await readJson(req);
    const unknown = Object.keys(b).filter((k) => !['username', 'password', 'status'].includes(k));
    if (unknown.length) throw httpError(400, `Unknown field: ${unknown[0]}`);
    if (!Object.keys(b).length) throw httpError(400, 'Nothing to update.');

    let username = target.username, status = target.status, hash = null;
    if (b.username !== undefined) {
      const u = sec.validateUsername(b.username);
      if (u.error) throw httpError(400, u.error);
      username = u.value;
    }
    if (b.status !== undefined) {
      if (!ALLOWED_STATUS.has(b.status)) throw httpError(400, 'Status must be active or blocked.');
      status = b.status;
    }
    if (b.password !== undefined && b.password !== '') {
      const pe = sec.validatePassword(b.password, username);
      if (pe) throw httpError(400, pe);
      hash = await sec.hashPassword(b.password);
    }
    try {
      await run("UPDATE users SET username = $1, status = $2, password_hash = COALESCE($3, password_hash), updated_at = now() WHERE id = $4 AND role = 'user'",
        [username, status, hash, id]);
    } catch (e) { throw mapDbError(e); }

    // Blocking or changing a password signs that user out everywhere, immediately.
    if (status === 'blocked' || hash) await run(Q.sessionsOfUser, [id]);
    if (status !== target.status) await audit(db, actor.username, status === 'blocked' ? 'user.block' : 'user.unblock', username, ip);
    if (hash) await audit(db, actor.username, 'user.password_change', username, ip);
    if (username !== target.username) await audit(db, actor.username, 'user.rename', `${target.username} -> ${username}`, ip);
    return json(res, 200, { user: publicUser(await one(Q.userById, [id])) });
  }

  async function api(req, res, p, ip) {
    const m = req.method;

    // CSRF defence in depth (cookies are also SameSite=Strict)
    if (m !== 'GET' && m !== 'HEAD') {
      const site = req.headers['sec-fetch-site'];
      if (site && site !== 'same-origin' && site !== 'none') throw httpError(403, 'Cross-site request blocked.');
      const origin = req.headers.origin;
      if (origin) {
        let ok = false;
        try { ok = new URL(origin).host === expectedHost(req); } catch { ok = false; }
        if (!ok) throw httpError(403, 'Cross-site request blocked.');
      }
    }

    if (p === '/api/auth/login' && m === 'POST') return login(req, res, ip);

    if (p === '/api/auth/logout' && m === 'POST') {
      const s = await sessionFrom(req);
      if (s) await run(Q.sessionDelete, [s.tokenHash]);
      clearCookie(res);
      return json(res, 200, { ok: true });
    }

    // ---- everything below needs a valid session ----
    const session = await sessionFrom(req);
    if (!session) throw httpError(401, 'Not signed in.');
    const me = session.user;

    if (p === '/api/auth/me' && m === 'GET') return json(res, 200, { username: me.username, role: me.role });

    // ---- everything below is Super Admin only (checked on the server, from the database) ----
    if (p.startsWith('/api/admin/')) {
      if (me.role !== 'superadmin') throw httpError(403, 'Forbidden.');

      if (p === '/api/admin/stats' && m === 'GET') {
        const s = await one(Q.stats);
        return json(res, 200, { max: MAX_USERS, total: Number(s.total), active: Number(s.active), blocked: Number(s.blocked), remaining: MAX_USERS - Number(s.total) });
      }
      if (p === '/api/admin/users' && m === 'GET') return json(res, 200, { users: (await all(Q.listUsers)).map(publicUser) });
      if (p === '/api/admin/users' && m === 'POST') return adminCreate(req, res, me, ip);
      if (p === '/api/admin/audit' && m === 'GET') return json(res, 200, { events: (await all(Q.audit)).map((e) => ({ ...e, at: iso(e.at) })) });

      const mm = /^\/api\/admin\/users\/(\d{1,9})$/.exec(p);
      if (mm) {
        const id = Number(mm[1]);
        if (m === 'PATCH') return adminUpdate(req, res, me, ip, id);
        if (m === 'DELETE') {
          const target = await one(Q.userById, [id]);
          if (!target) throw httpError(404, 'User not found.');
          await run("DELETE FROM users WHERE id = $1 AND role = 'user'", [id]); // sessions cascade
          await audit(db, me.username, 'user.delete', target.username, ip);
          return json(res, 200, { ok: true });
        }
      }
    }
    throw httpError(404, 'Not found.');
  }

  /* ---------- router ---------- */
  async function route(req, res) {
    const p = new URL(req.url, 'http://localhost').pathname;
    const ip = clientIp(req);
    const m = req.method;
    const isRead = m === 'GET' || m === 'HEAD';

    if (p === '/healthz' && isRead) return send(res, 200, 'ok', { 'Content-Type': 'text/plain' });
    if (p.startsWith('/api/')) return api(req, res, p, ip);
    if (!isRead) throw httpError(405, 'Method not allowed.');

    if (PUBLIC_FILES[p]) return asset(res, PUBLIC_FILES[p], true);

    const session = await sessionFrom(req);

    if (p === '/') return redirect(res, session ? '/app' : '/login');
    if (p === '/login') return session ? redirect(res, session.user.role === 'superadmin' ? '/admin' : '/app') : page(res, LOGIN_HTML, CSP_STRICT);
    if (p === '/app') return session ? page(res, APP_HTML, CSP_APP) : redirect(res, '/login');

    if (p === '/admin' || ADMIN_FILES[p]) {
      if (!session) return redirect(res, '/login');
      if (session.user.role !== 'superadmin') return denyPage(res, 403, 'Access denied');
      return p === '/admin' ? page(res, ADMIN_HTML, CSP_STRICT) : asset(res, ADMIN_FILES[p], false);
    }
    return denyPage(res, 404, 'Page not found');
  }

  /** Handles one request. Used by the local HTTP server and by the Netlify Function adapter. */
  const handle = (req, res) => route(req, res).catch((e) => {
    if (res.headersSent) return res.end();
    if (e && e.status) return json(res, e.status, { error: e.message, ...(e.extra || {}) });
    console.error(e);
    return json(res, 500, { error: 'Server error.' });
  });

  const server = http.createServer(handle);
  server.requestTimeout = 30000;
  server.headersTimeout = 15000;
  return { server, db, handle };
}

module.exports = { createApp };

if (require.main === module) {
  const cfg = baseConfig;
  (async () => {
    const db = openDb(cfg.databaseUrl, { max: cfg.dbPoolMax });
    if (cfg.autoMigrate) {
      const applied = await migrate(db, { log: (m) => console.log(`[db] ${m}`) });
      if (!applied.length) console.log('[db] schema is up to date');
    }
    const { server } = createApp({ cfg, db });
    await db.query('DELETE FROM sessions WHERE expires_at <= $1', [Date.now()]);
    const hasAdmin = (await db.query("SELECT 1 FROM users WHERE role='superadmin'")).rowCount > 0;
    if (!hasAdmin) console.warn('\n[!] No Super Admin exists yet. Create it with:  npm run create-admin\n');
    if (!cfg.cookieSecure) console.warn('[!] COOKIE_SECURE is off. Use HTTPS and set COOKIE_SECURE=true in production.');
    server.listen(cfg.port, cfg.host, () => console.log(`NumNova running on http://${cfg.host}:${cfg.port}`));
    const stop = () => { server.close(() => { db.end().finally(() => process.exit(0)); }); setTimeout(() => process.exit(0), 3000).unref(); };
    process.on('SIGTERM', stop);
    process.on('SIGINT', stop);
  })().catch((e) => { console.error('Start-up failed:', e.message); process.exit(1); });
}
