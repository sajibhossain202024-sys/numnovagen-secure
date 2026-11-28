'use strict';
const sec = require('./security');

const SUPERADMIN_MIN_PASSWORD = 12;

async function audit(db, actor, action, target, ip) {
  await db.query('INSERT INTO audit_log(actor, action, target, ip) VALUES ($1,$2,$3,$4)', [actor ?? null, action, target ?? null, ip ?? null]);
  // keep the log bounded
  await db.query('DELETE FROM audit_log WHERE id <= (SELECT MAX(id) FROM audit_log) - 1000');
}

async function createSuperAdmin(db, username, password) {
  const u = sec.validateUsername(username, { allowReserved: true });
  if (u.error) throw new Error(u.error);
  const pe = sec.validatePassword(password, u.value, SUPERADMIN_MIN_PASSWORD);
  if (pe) throw new Error(pe);
  const hash = await sec.hashPassword(password);
  try {
    await db.query("INSERT INTO users(username, password_hash, role, status) VALUES ($1,$2,'superadmin','active')", [u.value, hash]);
  } catch (e) {
    if (e.code === '23505') throw new Error('A Super Admin (or this username) already exists.');
    throw e;
  }
  await audit(db, 'cli', 'superadmin.created', u.value, null);
  return u.value;
}

async function resetSuperAdminPassword(db, password) {
  const row = (await db.query("SELECT id, username FROM users WHERE role='superadmin'")).rows[0];
  if (!row) throw new Error('No Super Admin exists yet. Run: npm run create-admin');
  const pe = sec.validatePassword(password, row.username, SUPERADMIN_MIN_PASSWORD);
  if (pe) throw new Error(pe);
  const hash = await sec.hashPassword(password);
  await db.query('UPDATE users SET password_hash=$1, updated_at=now() WHERE id=$2', [hash, row.id]);
  await db.query('DELETE FROM sessions WHERE user_id=$1', [row.id]);
  await audit(db, 'cli', 'superadmin.password_reset', row.username, null);
  return row.username;
}

module.exports = { createSuperAdmin, resetSuperAdminPassword, audit, SUPERADMIN_MIN_PASSWORD };
