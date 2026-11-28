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
function openDb(url, { max = 5, options } = {}) {
  if (!url) {
    throw new Error('DATABASE_URL is not set. Set it to your Neon connection string (see .env.example).');
  }
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('DATABASE_URL is not a valid connection string.'); }
  const cfg = {
    connectionString: url,
    max,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 20_000,
    keepAlive: true,
    ...(options ? { options } : {})
  };
  if (!parsed.searchParams.has('sslmode') && !isLocal(parsed.hostname)) cfg.ssl = { rejectUnauthorized: true };
  const pool = new Pool(cfg);
  // An idle client can be dropped when Neon suspends the compute. Never crash on that.
  pool.on('error', (e) => console.error('[db] idle client error:', e.code || e.message));
  return pool;
}

module.exports = { openDb, MAX_USERS };
