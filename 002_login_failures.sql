-- Brute-force counters now live in the database, so the limit holds across every serverless
-- instance (an in-memory counter would reset on each cold start and be split between instances).
-- `key` is a SHA-256 of "<namespace>|<ip or ip|username>": no raw IPs or usernames are stored.
CREATE TABLE login_failures (
  key      TEXT PRIMARY KEY,
  count    INTEGER NOT NULL,
  reset_at BIGINT NOT NULL            -- epoch milliseconds
);
CREATE INDEX login_failures_reset ON login_failures (reset_at);
