/*
 * db/database.js — SQLite connection singleton
 *
 * SQL INJECTION DEFENSE:
 *   All queries throughout this app use better-sqlite3's parameterized
 *   statement API (.prepare() + .run() / .get() / .all() with bound values).
 *   User-supplied input is NEVER concatenated into a SQL string — the driver
 *   sends parameters separately so the DB engine treats them as data, not code.
 *
 * better-sqlite3 is synchronous, which keeps the code simple and avoids
 * callback/promise mistakes that could leave transactions half-open.
 */

const Database = require('better-sqlite3')
const path = require('path')
const fs = require('fs')

const DB_PATH = path.join(__dirname, 'gemvault.db')
const SCHEMA_PATH = path.join(__dirname, 'schema.sql')

// Gem types the application recognizes — enforced as a whitelist in transfer logic
const GEM_TYPES = ['ruby', 'sapphire', 'emerald', 'topaz', 'amethyst', 'diamond']

let db

function getDb() {
  if (!db) {
    db = new Database(DB_PATH)

    // WAL mode: better concurrent read performance
    db.pragma('journal_mode = WAL')

    // Enforce foreign key constraints (SQLite disables them by default)
    db.pragma('foreign_keys = ON')

    // Create tables if they don't exist yet
    const schema = fs.readFileSync(SCHEMA_PATH, 'utf8')
    db.exec(schema)
  }
  return db
}

module.exports = { getDb, GEM_TYPES }
