'use strict';
/* Resets the Super Admin password (needs shell access to the server). Signs the admin out everywhere. */
const config = require('../src/config');
const { openDb } = require('../src/db');
const { migrate } = require('./migrate');
const { resetSuperAdminPassword, SUPERADMIN_MIN_PASSWORD } = require('../src/users');
const { ask } = require('./prompt');

(async () => {
  const db = openDb(config.databaseUrl, { max: 1 });
  try { await migrate(db); } catch (e) { console.error(e.message); process.exit(1); }
  const p1 = await ask(`New Super Admin password (min ${SUPERADMIN_MIN_PASSWORD} chars): `, { hidden: true });
  const p2 = await ask('Repeat password: ', { hidden: true });
  if (p1 !== p2) { console.error('\nPasswords do not match. Nothing was changed.'); process.exit(1); }
  try {
    const name = await resetSuperAdminPassword(db, p1);
    console.log(`\nPassword updated for "${name}". All of its sessions were closed.`);
  } catch (e) {
    console.error('\n' + e.message);
    process.exit(1);
  }
  await db.end();
})().catch((e) => { console.error(e.message); process.exit(1); });
