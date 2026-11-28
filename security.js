'use strict';
const crypto = require('node:crypto');

/* ---------- Password hashing: scrypt (memory-hard), per-password random salt ---------- */
const N = 32768, R = 8, P = 1, KEYLEN = 64;

function scrypt(password, salt, n, r, p, len) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password.normalize('NFKC'), salt, len, { N: n, r, p, maxmem: 128 * n * r * 2 },
      (err, key) => (err ? reject(err) : resolve(key)));
  });
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, N, R, P, KEYLEN);
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  try {
    const [alg, n, r, p, salt, hash] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(hash, 'base64');
    const actual = await scrypt(password, Buffer.from(salt, 'base64'), +n, +r, +p, expected.length);
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

let dummy;
/** A real hash we verify against when the username does not exist (equalises timing). */
async function dummyHash() {
  return dummy || (dummy = await hashPassword(crypto.randomBytes(18).toString('base64')));
}

/* ---------- Session tokens ---------- */
const newToken = () => crypto.randomBytes(32).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

/* ---------- Validation ---------- */
const RESERVED = new Set(['admin', 'administrator', 'superadmin', 'super-admin', 'root', 'owner', 'system', 'support']);

function validateUsername(value, { allowReserved = false } = {}) {
  const v = typeof value === 'string' ? value.trim() : '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$/.test(v)) {
    return { error: 'Username must be 3-32 characters: letters, numbers, dot, dash or underscore.' };
  }
  if (!allowReserved && RESERVED.has(v.toLowerCase())) return { error: 'This username is reserved.' };
  return { value: v };
}

function validatePassword(value, username, min = 10) {
  if (typeof value !== 'string') return `Password must be at least ${min} characters.`;
  if (value.length < min) return `Password must be at least ${min} characters.`;
  if (value.length > 128) return 'Password must be at most 128 characters.';
  if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value)) return 'Password must contain at least one letter and one number.';
  if (username && value.toLowerCase().includes(String(username).toLowerCase())) return 'Password must not contain the username.';
  return null;
}

/* ---------- Failure counter (brute-force protection) ---------- */
class FailureLimiter {
  constructor(max, windowMs) { this.max = max; this.windowMs = windowMs; this.map = new Map(); }
  check(key) {
    const e = this.map.get(key);
    if (!e || e.reset <= Date.now()) return { ok: true };
    return e.count >= this.max ? { ok: false, retryAfter: Math.ceil((e.reset - Date.now()) / 1000) } : { ok: true };
  }
  fail(key) {
    const now = Date.now();
    const e = this.map.get(key);
    if (!e || e.reset <= now) this.map.set(key, { count: 1, reset: now + this.windowMs });
    else e.count += 1;
  }
  clear(key) { this.map.delete(key); }
  sweep() { const now = Date.now(); for (const [k, e] of this.map) if (e.reset <= now) this.map.delete(k); }
}

module.exports = { hashPassword, verifyPassword, dummyHash, newToken, sha256, validateUsername, validatePassword, FailureLimiter, RESERVED };
