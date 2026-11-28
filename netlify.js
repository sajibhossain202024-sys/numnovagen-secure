'use strict';
/*
 * Netlify Functions adapter. Turns a Lambda-style event into the minimal request/response objects the
 * existing router uses, so every route, header, cookie and security check behaves exactly as before.
 */
const { Readable } = require('node:stream');
const baseConfig = require('./config');

const FN_PREFIX = /^\/\.netlify\/functions\/server(?=\/|$)/;

class FakeReq extends Readable {
  constructor(event) {
    super();
    this.method = String(event.httpMethod || 'GET').toUpperCase();
    this.headers = {};
    for (const [k, v] of Object.entries(event.headers || {})) this.headers[k.toLowerCase()] = String(v);
    let path;
    let qs = '';
    try {
      const u = new URL(event.rawUrl);
      path = u.pathname; qs = u.search;
    } catch {
      path = event.path || '/';
      const q = new URLSearchParams(event.queryStringParameters || {}).toString();
      qs = q ? `?${q}` : '';
    }
    path = path.replace(FN_PREFIX, '') || '/';
    this.url = (path.startsWith('/') ? path : `/${path}`) + qs;
    this.socket = { remoteAddress: this.headers['x-nf-client-connection-ip'] || 'unknown' };
    const body = event.body ? Buffer.from(event.body, event.isBase64Encoded ? 'base64' : 'utf8') : null;
    if (body) this.push(body);
    this.push(null);
  }
  _read() {}
}

class FakeRes {
  constructor(resolve) { this.statusCode = 200; this.headers = {}; this.headersSent = false; this._resolve = resolve; }
  setHeader(k, v) { this.headers[String(k).toLowerCase()] = v; }
  writeHead(status, headers = {}) { this.statusCode = status; for (const [k, v] of Object.entries(headers)) this.setHeader(k, v); }
  end(body) {
    this.headersSent = true;
    const out = {}; const multi = {};
    for (const [k, v] of Object.entries(this.headers)) {
      if (k === 'content-length' || k === 'transfer-encoding') continue;   // the platform computes these
      if (Array.isArray(v)) multi[k] = v.map(String); else out[k] = String(v);
    }
    this._resolve({
      statusCode: this.statusCode,
      headers: out,
      ...(Object.keys(multi).length ? { multiValueHeaders: multi } : {}),
      body: body ? Buffer.from(body).toString('utf8') : '',
      isBase64Encoded: false
    });
  }
}

/**
 * Build the Netlify handler. `getApp` lazily creates the app once per warm instance;
 * a failed start-up is not cached, so the next request retries.
 */
function createHandler({ getApp }) {
  return async function handler(event, context) {
    if (context) context.callbackWaitsForEmptyEventLoop = false;   // do not wait for the idle DB pool
    let app;
    try { app = await getApp(); } catch (e) {
      console.error('[start-up] failed:', e.message);
      return { statusCode: 503, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: JSON.stringify({ error: 'Service temporarily unavailable.' }) };
    }
    return new Promise((resolve) => { app.handle(new FakeReq(event), new FakeRes(resolve)); });
  };
}

/** Default wiring used by the real function: one cached app per warm instance. */
let appPromise = null;
function defaultGetApp(env = process.env) {
  if (!appPromise) {
    appPromise = (async () => {
      const { openDb } = require('./db');
      const { migrate } = require('../scripts/migrate');
      const { createApp } = require('./server');
      const cfg = baseConfig.forServerless(env);
      const db = openDb(cfg.databaseUrl, { max: cfg.dbPoolMax, connectTimeoutMs: 8000 });
      try {
        if (cfg.autoMigrate) await migrate(db, { log: (m) => console.log(`[db] ${m}`) });
        return createApp({ cfg, db });
      } catch (e) { await db.end().catch(() => {}); throw e; }
    })().catch((e) => { appPromise = null; throw e; });
  }
  return appPromise;
}

module.exports = { createHandler, FakeReq, FakeRes, handler: createHandler({ getApp: () => defaultGetApp() }) };
