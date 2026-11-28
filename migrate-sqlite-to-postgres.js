'use strict';
/*
 * One-time import of the old SQLite database into Neon PostgreSQL.
 *
 *   npm run import-sqlite -- ./path/to/numnova.db            (dry run, changes nothing)
 *   npm run import-sqlite -- ./path/to/numnova.db --apply    (performs the import)
 *
 * - The SQLite file is opened READ-ONLY and is never modified.
 * - Password hashes are copied byte-for-byte, so every user keeps the same password.
 * - User ids are preserved. Everything runs in one transaction: all or nothing.
 * - Refuses to run if the Postgres users table already has rows (no accidental double import).
 * - Old login sessions are NOT copied: everyone simply signs in once again.
 * - Needs only DATABASE_URL (from the environment / .env). Nothing secret is printed.
 */
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const config = require('../src/config');
const { openDb } = require('../src/db');
const { migrate } = require('./migrate');

async function importSqlite(pool, sqliteFile, { apply = false, log = console.log } = {}) {
  if (!fs.existsSync(sqliteFile)) throw new Error(`SQLite file not found: ${sqliteFile}`);
  const lite = new DatabaseSync(sqliteFile, { readOnly: true });
  try {
    const users = lite.prepare('SELECT id, username, password_hash, role, status, created_at, updated_at, last_login_at FROM users ORDER BY id').all();
    const audit = lite.prepare('SELECT id, at, actor, action, target, ip FROM audit_log ORDER BY id').all();
    const regular = users.filter((u) => u.role === 'user').length;
    const admins = users.filter((u) => u.role === 'superadmin').length;
    log(`Found in SQLite: ${users.length} users (${admins} super admin, ${regular} regular), ${audit.length} audit entries.`);
    if (regular > 10 || admins > 1) throw new Error('SQLite data violates the 1 super admin / 10 user rules; refusing to import.');
    if (!users.length) throw new Error('The SQLite database has no users; nothing to import.');
    for (const u of users) if (!String(u.password_hash).startsWith('scrypt$')) throw new Error(`User "${u.username}" has an unexpected password hash format; refusing to import.`);

    await migrate(pool);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('LOCK TABLE users, audit_log IN EXCLUSIVE MODE');
      const existing = Number((await client.query('SELECT COUNT(*) AS n FROM users')).rows[0].n);
      if (existing > 0) throw new Error(`The Postgres database already contains ${existing} user(s). Import cancelled to avoid duplicates.`);
      for (const u of users) {
        await client.query(
          `INSERT INTO users(id, username, password_hash, role, status, created_at, updated_at, last_login_at)
           OVERRIDING SYSTEM VALUE VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [u.id, u.username, u.password_hash, u.role, u.status, u.created_at, u.updated_at, u.last_login_at]);
      }
      for (const a of audit) {
        await client.query('INSERT INTO audit_log(id, at, actor, action, target, ip) OVERRIDING SYSTEM VALUE VALUES ($1,$2,$3,$4,$5,$6)',
          [a.id, a.at, a.actor, a.action, a.target, a.ip]);
      }
      // Continue the id counters after the highest imported id.
      await client.query("SELECT setval(pg_get_serial_sequence('users','id'), GREATEST((SELECT COALESCE(MAX(id),0) FROM users), 1), (SELECT COUNT(*) > 0 FROM users))");
      await client.query("SELECT setval(pg_get_serial_sequence('audit_log','id'), GREATEST((SELECT COALESCE(MAX(id),0) FROM audit_log), 1), (SELECT COUNT(*) > 0 FROM audit_log))");

      const nu = Number((await client.query('SELECT COUNT(*) AS n FROM users')).rows[0].n);
      const na = Number((await client.query('SELECT COUNT(*) AS n FROM audit_log')).rows[0].n);
      if (nu !== users.length || na !== audit.length) throw new Error('Row counts do not match after import; rolled back.');
      if (!apply) { await client.query('ROLLBACK'); log(`DRY RUN OK: would import ${nu} users and ${na} audit entries. Re-run with --apply to do it.`); return { applied: false, users: nu, audit: na }; }
      await client.query('COMMIT');
      log(`Imported ${nu} users and ${na} audit entries. Verified counts match.`);
      return { applied: true, users: nu, audit: na };
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally { client.release(); }
  } finally { lite.close(); }
}

module.exports = { importSqlite };

if (require.main === module) {
  const args = process.argv.slice(2);
  const file = args.find((a) => !a.startsWith('--'));
  if (!file) { console.error('Usage: npm run import-sqlite -- <path-to-numnova.db> [--apply]'); process.exit(1); }
  const pool = openDb(config.databaseUrl, { max: 1 });
  importSqlite(pool, path.resolve(file), { apply: args.includes('--apply') })
    .catch((e) => { console.error('Import failed:', e.message); process.exitCode = 1; })
    .finally(() => pool.end());
}
