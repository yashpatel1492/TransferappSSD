-- Gem Vault Database Schema
-- All queries against these tables use parameterized statements (never string concatenation)
-- to prevent SQL Injection (OWASP A03:2021)

CREATE TABLE IF NOT EXISTS users (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  username   TEXT    UNIQUE NOT NULL,
  -- Password is stored as a PBKDF2-derived hash (hex), never plaintext
  -- Salt is stored separately so each user has a unique salt (prevents rainbow tables)
  password_hash TEXT NOT NULL,
  salt          TEXT NOT NULL,
  created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Each user starts with a fixed set of gem types at quantity 0.
-- Gem types are enforced by the application layer (whitelist), not a FK,
-- to keep the schema simple while still preventing arbitrary injection.
CREATE TABLE IF NOT EXISTS gems (
  user_id  INTEGER NOT NULL REFERENCES users(id),
  gem_type TEXT    NOT NULL,   -- 'ruby' | 'sapphire' | 'emerald' | 'topaz' | 'amethyst' | 'diamond'
  quantity INTEGER NOT NULL DEFAULT 0 CHECK (quantity >= 0),
  PRIMARY KEY (user_id, gem_type)
);

-- Immutable audit log of every transfer for traceability
CREATE TABLE IF NOT EXISTS transfers (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  from_user_id INTEGER NOT NULL REFERENCES users(id),
  to_user_id   INTEGER NOT NULL REFERENCES users(id),
  gem_type     TEXT    NOT NULL,
  quantity     INTEGER NOT NULL CHECK (quantity > 0),
  created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
);
