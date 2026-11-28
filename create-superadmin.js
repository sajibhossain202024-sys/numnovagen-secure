'use strict';
/* Creates the one and only Super Admin. Run it once, on the server, from a terminal. */
const config = require('../src/config');
const { openDb } = require('../src/db');
const { migrate } = require('./migrate');
const { createSuperAdmin, SUPERADMIN_MIN_PASSWORD } = require('../src/users');
const { ask } = require('./prompt');

(async () => {
  const db = openDb(config.databaseUrl, { max: 1 });
  try { await migrate(db); } catch (e) { console.error(e.message); process.exit(1); }
  const existing = (await db.query("SELECT username FROM users WHERE role='superadmin'")).rows[0];
  if (existing) {
    console.error(`A Super Admin already exists ("${existing.username}"). To change its password run: npm run reset-admin-password`);
    process.exit(1);
  }
  console.log('Create the NumNova Super Admin (stored only as a salted scrypt hash).\n');
  const username = (await ask('Super Admin username: ')).trim();
  const p1 = await ask(`Password (min ${SUPERADMIN_MIN_PASSWORD} chars, letters + numbers): `, { hidden: true });
  const p2 = await ask('Repeat password: ', { hidden: true });
  if (p1 !== p2) { console.error('\nPasswords do not match. Nothing was created.'); process.exit(1); }
  try {
    const name = await createSuperAdmin(db, username, p1);
    console.log(`\nDone. Super Admin "${name}" created. Start the server with: npm start, then sign in at /login`);
  } catch (e) {
    console.error('\n' + e.message);
    process.exit(1);
  }
  await db.end();
})().catch((e) => { console.error(e.message); process.exit(1); });
