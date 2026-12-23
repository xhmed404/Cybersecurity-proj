-- ScamCheck database schema (Cloudflare D1 / SQLite). Use this for a NEW database.
-- If you already created the tables with the older version, run upgrade.sql once instead.

-- One row per account. Only a salted password hash is stored, never the password.
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT    NOT NULL UNIQUE,
  password_hash TEXT    NOT NULL,                 -- pbkdf2$iterations$salt$hash
  role          TEXT    NOT NULL DEFAULT 'user',  -- 'admin' or 'user'. The admin is created with: npm run admin:local
  created_at    INTEGER NOT NULL                  -- milliseconds since 1970
);

-- One row per signed-in browser. Only a hash of the session token is stored,
-- so a database leak does not expose working sessions.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT    PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,                    -- absolute limit
  last_seen  INTEGER NOT NULL                     -- used for the 10-minute idle timeout
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_exp  ON sessions(expires_at);

-- Failed login attempts, used to slow down password guessing.
CREATE TABLE IF NOT EXISTS login_attempts (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT    NOT NULL,
  ip       TEXT    NOT NULL,
  at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_user ON login_attempts(username, at);
CREATE INDEX IF NOT EXISTS idx_attempts_ip   ON login_attempts(ip, at);

-- Activity log shown to administrators. It never holds passwords, tokens, keys or full links.
CREATE TABLE IF NOT EXISTS audit_log (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  at       INTEGER NOT NULL,
  event    TEXT    NOT NULL,
  username TEXT    NOT NULL,
  ok       INTEGER NOT NULL,                      -- 1 = allowed, 0 = refused or failed
  detail   TEXT    NOT NULL DEFAULT '',
  ip       TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);

-- One row per live link check, used for the per-user rate limit.
CREATE TABLE IF NOT EXISTS check_events (
  user_id INTEGER NOT NULL,
  at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checks_user ON check_events(user_id, at);
