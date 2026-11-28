'use strict';
const { sha256 } = require('./security');

/**
 * Failure counter stored in PostgreSQL (table login_failures).
 * Same behaviour as the old in-memory FailureLimiter, but shared by all serverless instances.
 */
class DbFailureLimiter {
  constructor(db, namespace, max, windowMs) { this.db = db; this.ns = namespace; this.max = max; this.windowMs = windowMs; }
  key(k) { return sha256(`${this.ns}|${k}`); }
  async check(k) {
    const now = Date.now();
    const row = (await this.db.query('SELECT count, reset_at FROM login_failures WHERE key = $1', [this.key(k)])).rows[0];
    if (!row || Number(row.reset_at) <= now) return { ok: true };
    return row.count >= this.max ? { ok: false, retryAfter: Math.ceil((Number(row.reset_at) - now) / 1000) } : { ok: true };
  }
  async fail(k) {
    const now = Date.now();
    await this.db.query(
      `INSERT INTO login_failures(key, count, reset_at) VALUES ($1, 1, $2)
       ON CONFLICT (key) DO UPDATE SET
         count    = CASE WHEN login_failures.reset_at <= $3 THEN 1 ELSE login_failures.count + 1 END,
         reset_at = CASE WHEN login_failures.reset_at <= $3 THEN $2 ELSE login_failures.reset_at END`,
      [this.key(k), now + this.windowMs, now]);
  }
  async clear(k) { await this.db.query('DELETE FROM login_failures WHERE key = $1', [this.key(k)]); }
}

module.exports = { DbFailureLimiter };
