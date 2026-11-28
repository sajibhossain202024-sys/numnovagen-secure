'use strict';

const bool = (v, d) => (v === undefined || v === '' ? d : /^(1|true|yes|on)$/i.test(v));
const secure = bool(process.env.COOKIE_SECURE, process.env.NODE_ENV === 'production');

const config = {
  port: Number(process.env.PORT) || 3000,
  host: process.env.HOST || '0.0.0.0',
  // Neon PostgreSQL connection string. Read from the environment only; never hard-code or log it.
  databaseUrl: process.env.DATABASE_URL || '',
  // Render Free has little RAM and Neon Free has a connection cap: keep the pool small.
  dbPoolMax: Number(process.env.DB_POOL_MAX) || 5,
  // Apply pending SQL migrations automatically at start-up (Render Free has no pre-deploy command).
  autoMigrate: bool(process.env.AUTO_MIGRATE, true),
  sessionHours: Number(process.env.SESSION_HOURS) || 12,
  cookieSecure: secure,
  trustProxy: bool(process.env.TRUST_PROXY, false),
  cookieName: secure ? '__Host-nn_sid' : 'nn_sid'
};

module.exports = config;

/**
 * Settings for the Netlify Function. Netlify variables set in netlify.toml are not guaranteed to
 * reach the function at run time, so the safe production defaults are built in here:
 * HTTPS cookies on, and the Netlify edge trusted as the proxy. Environment variables still override.
 */
module.exports.forServerless = (env = process.env) => {
  const local = env.NETLIFY_DEV === 'true' || env.NETLIFY_LOCAL === 'true';
  const cookieSecure = bool(env.COOKIE_SECURE, !local);
  return {
    ...config,
    serverless: true,
    databaseUrl: env.DATABASE_URL || '',
    dbPoolMax: Number(env.DB_POOL_MAX) || 2,       // one function instance should hold very few connections
    cookieSecure,
    trustProxy: bool(env.TRUST_PROXY, true),
    cookieName: cookieSecure ? '__Host-nn_sid' : 'nn_sid'
  };
};
