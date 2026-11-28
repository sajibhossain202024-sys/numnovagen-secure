-- NumNova initial PostgreSQL schema (Neon). Applied once by scripts/migrate.js.
-- Mirrors the former SQLite schema, including every database-level guard.

CREATE TABLE users (
  id            INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  username      TEXT NOT NULL CHECK (char_length(username) BETWEEN 3 AND 32),
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('superadmin','user')),
  status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','blocked')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ
);

-- Usernames are unique case-insensitively (same behaviour as SQLite's COLLATE NOCASE).
CREATE UNIQUE INDEX users_username_lower ON users (lower(username));

-- Exactly one Super Admin can ever exist.
CREATE UNIQUE INDEX one_superadmin ON users (role) WHERE role = 'superadmin';

-- The 10-user limit lives in the database, so no code path can bypass it.
-- An advisory lock serialises concurrent inserts so two requests cannot both slip past the count.
CREATE FUNCTION nn_limit_users() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.role = 'user' THEN
    PERFORM pg_advisory_xact_lock(727001);
    IF (SELECT COUNT(*) FROM users WHERE role = 'user') >= 10 THEN
      RAISE EXCEPTION 'USER_LIMIT_REACHED' USING ERRCODE = 'P0001';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER limit_users BEFORE INSERT ON users
  FOR EACH ROW EXECUTE FUNCTION nn_limit_users();

-- Roles can never change (no promoting a user, no demoting the Super Admin).
CREATE FUNCTION nn_role_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ROLE_IMMUTABLE' USING ERRCODE = 'P0001';
END $$;
CREATE TRIGGER role_is_immutable BEFORE UPDATE OF role ON users
  FOR EACH ROW WHEN (NEW.role IS DISTINCT FROM OLD.role) EXECUTE FUNCTION nn_role_immutable();

-- The Super Admin cannot be deleted or blocked.
CREATE FUNCTION nn_superadmin_protected() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SUPERADMIN_PROTECTED' USING ERRCODE = 'P0001';
END $$;
CREATE TRIGGER superadmin_no_delete BEFORE DELETE ON users
  FOR EACH ROW WHEN (OLD.role = 'superadmin') EXECUTE FUNCTION nn_superadmin_protected();
CREATE TRIGGER superadmin_no_block BEFORE UPDATE OF status ON users
  FOR EACH ROW WHEN (OLD.role = 'superadmin' AND NEW.status <> 'active') EXECUTE FUNCTION nn_superadmin_protected();

-- Only a SHA-256 of the session token is stored, never the token itself.
-- Sessions live in the database, so logins survive Render Free spin-downs and restarts.
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at BIGINT NOT NULL,          -- epoch milliseconds, as before
  ip         TEXT
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_exp  ON sessions (expires_at);

CREATE TABLE audit_log (
  id     INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor  TEXT,
  action TEXT NOT NULL,
  target TEXT,
  ip     TEXT
);
