'use strict';
const { Pool } = require('pg');

/** Hard limit on regular users. It is enforced by a database trigger (migrations/001_init.sql). */
const MAX_USERS = 10;

const isLocal = (host) => !host || host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.startsWith('/');

/**
 * Create a connection pool for Neon PostgreSQL.
 * - TLS is required for any non-local host (Neon only accepts TLS). A `sslmode` in the URL wins.
 * - Small pool + short idle timeout suit Render Free and Neon's auto-suspend.
 * - Generous connect timeout covers a cold Neon compute waking up.
 */
function openDb(url, { max = 5, options, connectTimeoutMs = 20_000 } = {}) {
  if (!url) {
    throw new Error('DATABASE_URL is not set. Set it to your Neon connection string (see .env.example).');
  }
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('DATABASE_URL is not a valid connection string.'); }
  const cfg = {
    connectionString: url,
    max,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: connectTimeoutMs,
    keepAlive: true,
    ...(options ? { options } : {})
  };
  if (!parsed.searchParams.has('sslmode') && !isLocal(parsed.hostname)) cfg.ssl = { rejectUnauthorized: true };
  const pool = new Pool(cfg);
  // An idle client can be dropped when Neon suspends the compute. Never crash on that.
  pool.on('error', (e) => console.error('[db] idle client error:', e.code || e.message));

  // A serverless instance is frozen between requests, so a pooled connection may have been closed by
  // Neon/the network while frozen. Such a failure happens before the statement runs, so retry once
  // on a fresh connection. Constraint violations, trigger errors etc. are never retried.
  const original = pool.query.bind(pool);
  pool.query = async (...args) => {
    try { return await original(...args); } catch (e) {
      if (!isConnectionError(e)) throw e;
      return original(...args);
    }
  };
  return pool;
}

const CONN_CODES = new Set(['ECONNRESET', 'EPIPE', 'ETIMEDOUT', 'ECONNREFUSED', '57P01', '57P02', '57P03', '08000', '08003', '08006']);
const CONN_MSG = /Connection terminated|terminating connection|connection error|timeout exceeded when trying to connect|Client has encountered/i;
function isConnectionError(e) { return !!e && (CONN_CODES.has(e.code) || CONN_MSG.test(String(e.message))); }

module.exports = { openDb, MAX_USERS, isConnectionError };
