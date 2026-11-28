'use strict';
/* Applies pending SQL files from /migrations to the database in DATABASE_URL. Safe to run repeatedly. */
const fs = require('node:fs');
const path = require('node:path');

const DIR = path.join(__dirname, '..', 'migrations');

/** Run every migration not yet recorded in schema_migrations. Each runs in its own transaction. */
async function migrate(pool, { log = () => {} } = {}) {
  const client = await pool.connect();
  try {
    // One migrator at a time (e.g. two Render instances starting together).
    await client.query('SELECT pg_advisory_lock(727000)');
    await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())');
    const done = new Set((await client.query('SELECT name FROM schema_migrations')).rows.map((r) => r.name));
    const files = fs.readdirSync(DIR).filter((f) => /^\d+_.+\.sql$/.test(f)).sort();
    const applied = [];
    for (const f of files) {
      if (done.has(f)) continue;
      const sql = fs.readFileSync(path.join(DIR, f), 'utf8');
      try {
        await client.query('BEGIN');
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations(name) VALUES ($1)', [f]);
        await client.query('COMMIT');
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw new Error(`Migration ${f} failed: ${e.message}`);
      }
      applied.push(f); log(`applied ${f}`);
    }
    return applied;
  } finally {
    await client.query('SELECT pg_advisory_unlock(727000)').catch(() => {});
    client.release();
  }
}

module.exports = { migrate };

if (require.main === module) {
  const config = require('../src/config');
  const { openDb } = require('../src/db');
  (async () => {
    const pool = openDb(config.databaseUrl, { max: 1 });
    try {
      const applied = await migrate(pool, { log: (m) => console.log(m) });
      console.log(applied.length ? `Done. ${applied.length} migration(s) applied.` : 'Database schema is up to date.');
    } catch (e) { console.error(e.message); process.exitCode = 1; } finally { await pool.end(); }
  })();
}
