-- Run this ONCE on a database created with the older schema.sql.
-- (Do not run it on a new database. A new database should use schema.sql.)
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';
ALTER TABLE sessions ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS audit_log (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  at       INTEGER NOT NULL,
  event    TEXT    NOT NULL,
  username TEXT    NOT NULL,
  ok       INTEGER NOT NULL,
  detail   TEXT    NOT NULL DEFAULT '',
  ip       TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);

CREATE TABLE IF NOT EXISTS check_events (
  user_id INTEGER NOT NULL,
  at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checks_user ON check_events(user_id, at);

-- After this, create your administrator with:  npm run admin:local  (and admin:remote)
