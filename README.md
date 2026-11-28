# NumNova Secure: Super Admin + User Management

Your existing **NumNova All-in-One Generator** (names, DOB, user agents) is served **unchanged**
(`private/generator.html` is byte-for-byte your current page). This project adds a real
backend around it: login, one Super Admin, up to 10 users, and an Admin Dashboard.

> **Storage: Neon PostgreSQL.** Accounts, sessions and the activity log live in Neon (set
> `DATABASE_URL`), so they survive restarts, redeploys and Render Free spin-downs.
> The earlier SQLite version is replaced; see [Migrating from SQLite](#migrating-from-sqlite).

## Requirements

* **Node.js 22.9 or newer** (`node -v`)
* A **Neon** PostgreSQL project (free tier is enough) and its connection string
* A host that can run Node: Render Free, Railway, Fly.io, a VPS... The app itself keeps **no
  files on disk**, so an ephemeral filesystem (Render Free) is fine.
* One npm dependency: [`pg`](https://node-postgres.com) (run `npm install` once).

## Setup (local)

```bash
cd numnova-secure
npm install                   # installs pg (creates package-lock.json: commit it)
cp .env.example .env          # paste your Neon DATABASE_URL, set COOKIE_SECURE as needed
npm run migrate               # creates the tables (also runs automatically on npm start)
npm run create-admin          # interactive; password hidden; run once
npm start                     # http://localhost:3000, then sign in at /login
```

## Deploy on Render Free + Neon

1. **Neon**: create a project, then copy the **pooled** connection string (host contains
   `-pooler`, ends with `?sslmode=require`).
2. **Render**: New Web Service from your repo (or use `render.yaml`). Build `npm install --omit=dev`,
   start `npm start`, Node 22.
3. In Render, set the environment variable **`DATABASE_URL`** (paste the Neon string there; never
   commit it) plus `COOKIE_SECURE=true` and `TRUST_PROXY=true`.
4. First start creates the tables automatically (`AUTO_MIGRATE=true`).
5. Create the Super Admin **from your own computer** (Render Free has no shell): put the same
   `DATABASE_URL` in a local `.env` and run `npm run create-admin`. If you are migrating from
   SQLite you already have one; skip this.

Free-tier behaviour to expect: Render Free sleeps after ~15 min idle (first request takes ~30-60 s to
wake) and Neon suspends an idle database (first query adds about a second). Nothing is lost:
users and sessions are in Neon. The app uses a 5-connection pool and a 20 s connect timeout for this.

## Migrating from SQLite

Your uploaded ZIP contained no `.db` file, so copy the live one (`DB_PATH`, default
`data/numnova.db`) from your old server first, then, with `DATABASE_URL` set:

```bash
npm run import-sqlite -- ./numnova.db            # dry run: reports what it found, changes nothing
npm run import-sqlite -- ./numnova.db --apply    # performs the import in one transaction
```

* Password hashes are copied unchanged, so **every user keeps their current password**.
* User ids, status, timestamps and the activity log are preserved.
* The SQLite file is opened read-only and is never modified (keep it as a backup).
* It refuses to run if Neon already has users, so it cannot import twice.
* Old login sessions are not copied: everyone signs in once more.

### How the Super Admin is created securely

* There is **no default account and no web sign-up page**. Nobody can claim the admin role
  by visiting the site first.
* The account is created only by `npm run create-admin`, which needs your `DATABASE_URL`.
* The password is typed with echo off, is never written to a file, log or environment
  variable, needs 12+ characters with a letter and a number, and is stored only as a salted
  **scrypt** hash.
* It refuses to run if a Super Admin already exists (the database also enforces one).
* Forgot the password? Run `npm run reset-admin-password`. It also signs the admin out everywhere.

## Features

| Requirement | How it is done |
|---|---|
| One Super Admin | Created by CLI; a unique index allows only one `superadmin` row |
| Up to 10 users | Super Admin creates them in the dashboard |
| Only Super Admin manages users | Every `/api/admin/*` route checks the role **from the database** on each request |
| Unique username + own password | Case-insensitive unique username; each password hashed separately |
| Users access the generator | `/app` serves the generator to any signed-in, active user |
| Users never reach the admin area | `/admin`, `/admin/admin.js`, `/admin/admin.css` and `/api/admin/*` return 403 for users; the admin code is never sent to them |
| Admin Dashboard | Total, Active, Blocked, Remaining slots, user table, search, add/edit/block/unblock/delete, activity log. Fully responsive |
| Password hashing | scrypt (N=32768, r=8, p=1), 16-byte random salt, constant-time compare |
| 10-user limit on the server | **PostgreSQL trigger** `limit_users` (with an advisory lock, so concurrent requests cannot slip past) aborts the 11th insert, even from a raw SQL console |

## Security design

* **Sessions**: random 256-bit token in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` and
  `__Host-` prefixed on HTTPS). Only the SHA-256 of the token is stored. Default life 12 h.
* **Block/delete/password change** deletes that user's sessions instantly.
* **Brute force**: 5 failed logins per IP+username and 30 per IP in 15 minutes, then HTTP 429.
  Unknown usernames take the same time as wrong passwords, and the error text is identical.
* **CSRF**: SameSite=Strict, plus `Origin` / `Sec-Fetch-Site` checks and JSON-only bodies.
* **Headers**: strict CSP (admin and login pages allow only your own scripts), `X-Frame-Options:
  DENY`, `nosniff`, `no-referrer`, HSTS on HTTPS, `no-store` on private pages.
* **Database guards** (triggers): max 10 users, roles are immutable, the Super Admin cannot be
  deleted or blocked, only one Super Admin.
* **Input validation** on every field; unknown fields are rejected; request size is capped.
* Every query is parameterised. `DATABASE_URL` is read only from the environment and is never logged; Neon connections use TLS.

## Deploy checklist

1. Serve it over **HTTPS** and set `COOKIE_SECURE=true`.
2. Behind Render/Railway/Nginx/Caddy/Cloudflare? Set `TRUST_PROXY=true` (and only then), so real
   client IPs are used for rate limiting.
3. Keep `DATABASE_URL` and `.env` out of Git (`.gitignore` already ignores `.env`). If the string ever
   leaks, rotate the password in the Neon console.
4. Enable Neon's point-in-time restore / take branches as backups.

## API (JSON)

| Method | Path | Who |
|---|---|---|
| POST | `/api/auth/login` | public (rate limited) |
| POST | `/api/auth/logout` | signed in |
| GET | `/api/auth/me` | signed in |
| GET | `/api/admin/stats` | Super Admin |
| GET / POST | `/api/admin/users` | Super Admin |
| PATCH / DELETE | `/api/admin/users/:id` | Super Admin (`username`, `password`, `status`) |
| GET | `/api/admin/audit` | Super Admin |

## Database schema and migrations

SQL lives in `migrations/` (`001_init.sql`: tables, indexes and the protective triggers). `npm run migrate`
applies anything pending, once, inside a transaction, guarded by a lock and recorded in
`schema_migrations`. To change the schema later, add `002_something.sql`; never edit an applied file.

## Tests

`npm test` runs 15 end-to-end tests: access control, validation, the 10-user limit through the API **and**
through raw SQL (including 16 simultaneous inserts), block/unblock, password change, delete, Super Admin
protections, CSRF, rate limiting, hash storage, **sessions surviving a restart**, idempotent migrations
and the SQLite import. They need a **disposable** database and use a temporary schema that is dropped after:

```bash
TEST_DATABASE_URL=postgresql://user:pass@localhost:5432/scratch npm test
```

They deliberately ignore `DATABASE_URL`, so they can never touch production data (a free Neon *branch* works well).
Without `TEST_DATABASE_URL` they are skipped.

## Honest limitations

* Your generator's name/DOB/user-agent lists live in the page's own JavaScript. The login
  keeps **non-users** out, but a signed-in user could read those lists with "view source".
  Keeping them truly secret would mean moving generation to the server, which I did not do
  because you asked not to change the existing features.
* The login rate limiter is in memory (it resets on restart, and applies per server instance).
