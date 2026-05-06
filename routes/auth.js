/*
 * routes/auth.js — Register, Login, Logout
 *
 * PASSWORD STORAGE (PBKDF2):
 *   We use Node's built-in crypto.pbkdf2Sync with:
 *     - 310,000 iterations (NIST SP 800-132 recommendation for PBKDF2-SHA256)
 *     - 32-byte random salt unique per user  → defeats rainbow-table attacks
 *     - SHA-256 as the PRF
 *     - 64-byte output key length
 *   The resulting hex string and the hex salt are stored in the DB.
 *   The plaintext password is NEVER stored or logged.
 *
 * USER ENUMERATION DEFENSE:
 *   Both "username not found" and "wrong password" return the identical
 *   error message and go through the same code path so that:
 *     1. The message doesn't reveal whether the account exists.
 *     2. Response timing is equalized — we always run pbkdf2 even when the
 *        user doesn't exist (using a dummy hash) so an attacker cannot time
 *        the response to detect account existence.
 *
 * XSS NOTE:
 *   User-supplied values (username, password) are never reflected back into
 *   HTML by this route. EJS auto-escapes all <%= %> output, so even if a
 *   username contained <script>, it would be rendered as text, not executed.
 *
 * RATE LIMITING:
 *   Login is protected by express-rate-limit (configured in server.js) to
 *   slow brute-force and credential-stuffing attacks.
 */

const express  = require('express')
const crypto   = require('crypto')
const jwt      = require('jsonwebtoken')
const { getDb, GEM_TYPES } = require('../db/database')
const { attachCsrf, verifyCsrf } = require('../middleware/csrf')

const router = express.Router()

// ─── Helpers ────────────────────────────────────────────────────────────────

const PBKDF2_ITERATIONS = 310_000
const PBKDF2_KEYLEN     = 64
const PBKDF2_DIGEST     = 'sha256'

// A pre-computed dummy hash used during login when the username doesn't exist.
// We run pbkdf2 against this so the response time matches a real failed login
// and an attacker cannot use timing to detect whether an account exists.
const DUMMY_SALT = crypto.randomBytes(32).toString('hex')
const DUMMY_HASH = crypto.pbkdf2Sync(
  'dummy', DUMMY_SALT, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST
).toString('hex')

function hashPassword(password, salt) {
  // Returns hex string of the derived key
  return crypto.pbkdf2Sync(
    password, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST
  ).toString('hex')
}

function issueJwt(res, user) {
  const token = jwt.sign(
    { sub: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '2h' }
  )

  // HttpOnly: JS cannot read this cookie → blocks XSS-based token theft
  // SameSite=Strict: browser won't send cookie on cross-site requests → CSRF defense layer 1
  // Secure: only sent over HTTPS in production
  res.cookie('token', token, {
    httpOnly: true,
    sameSite: 'Strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 2 * 60 * 60 * 1000, // 2 hours in ms
  })
}

// Validation: usernames are 3-30 chars, alphanumeric + underscore only.
// This is fail-fast input validation at the boundary — we reject bad input
// before it ever touches the database.
function isValidUsername(username) {
  return typeof username === 'string' && /^[a-zA-Z0-9_]{3,30}$/.test(username)
}

function isValidPassword(password) {
  // Minimum 8 chars — simple rule, fail-fast before any DB work
  return typeof password === 'string' && password.length >= 8 && password.length <= 128
}

// ─── GET /register ───────────────────────────────────────────────────────────

router.get('/register', attachCsrf, (req, res) => {
  res.render('register', { error: null, csrfToken: res.locals.csrfToken })
})

// ─── POST /register ──────────────────────────────────────────────────────────

router.post('/register', attachCsrf, verifyCsrf, (req, res) => {
  // Pull inputs from body — express.urlencoded() parsed these safely
  const username = (req.body.username || '').trim()
  const password = req.body.password || ''

  // VALIDATION (fail-fast): reject before any expensive operation
  if (!isValidUsername(username)) {
    return res.render('register', {
      error: 'Username must be 3–30 characters: letters, numbers, underscores only.',
      csrfToken: res.locals.csrfToken,
    })
  }
  if (!isValidPassword(password)) {
    return res.render('register', {
      error: 'Password must be 8–128 characters.',
      csrfToken: res.locals.csrfToken,
    })
  }

  const db = getDb()

  // Check uniqueness — parameterized query, no string interpolation
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username)
  if (existing) {
    return res.render('register', {
      error: 'That username is already taken.',
      csrfToken: res.locals.csrfToken,
    })
  }

  // Generate unique salt for this user — defeats rainbow tables
  const salt         = crypto.randomBytes(32).toString('hex')
  const passwordHash = hashPassword(password, salt)

  // Insert user — parameterized to prevent SQL injection
  const insertUser = db.prepare(
    'INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)'
  )
  const insertGem = db.prepare(
    'INSERT INTO gems (user_id, gem_type, quantity) VALUES (?, ?, ?)'
  )

  // Run both inserts in a transaction so we never get a user with no gems
  const register = db.transaction(() => {
    const result = insertUser.run(username, passwordHash, salt)
    const userId = result.lastInsertRowid
    // Seed every gem type at a starting quantity of 100 for demo purposes
    for (const gem of GEM_TYPES) {
      insertGem.run(userId, gem, 100)
    }
    return userId
  })

  const userId = register()

  issueJwt(res, { id: userId, username })
  res.redirect('/dashboard')
})

// ─── GET /login ──────────────────────────────────────────────────────────────

router.get('/login', attachCsrf, (req, res) => {
  res.render('login', { error: null, csrfToken: res.locals.csrfToken })
})

// ─── POST /login ─────────────────────────────────────────────────────────────

router.post('/login', attachCsrf, verifyCsrf, (req, res) => {
  const username = (req.body.username || '').trim()
  const password = req.body.password || ''

  // Fail-fast: reject obviously invalid input before touching the DB
  if (!isValidUsername(username) || !isValidPassword(password)) {
    // USER ENUMERATION DEFENSE: same generic message for all failure modes
    return res.render('login', {
      error: 'Invalid username or password.',
      csrfToken: res.locals.csrfToken,
    })
  }

  const db = getDb()

  // Parameterized query — username is bound, never concatenated
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  // USER ENUMERATION DEFENSE:
  //   Whether the user exists or not, we always run pbkdf2 so the response
  //   takes the same amount of time. An attacker timing responses cannot
  //   distinguish "no such user" from "wrong password".
  const storedHash = user ? user.password_hash : DUMMY_HASH
  const salt       = user ? user.salt          : DUMMY_SALT
  const attempt    = hashPassword(password, salt)

  // Use crypto.timingSafeEqual to prevent timing side-channel even in the
  // comparison step (prevents bit-by-bit timing leaks).
  const hashBuffer    = Buffer.from(storedHash, 'hex')
  const attemptBuffer = Buffer.from(attempt,    'hex')
  const match = crypto.timingSafeEqual(hashBuffer, attemptBuffer)

  if (!user || !match) {
    // USER ENUMERATION DEFENSE: identical error message regardless of which
    // condition failed — attacker cannot tell user-not-found from wrong-pw
    return res.render('login', {
      error: 'Invalid username or password.',
      csrfToken: res.locals.csrfToken,
    })
  }

  issueJwt(res, { id: user.id, username: user.username })
  res.redirect('/dashboard')
})

// ─── POST /logout ─────────────────────────────────────────────────────────────

router.post('/logout', (req, res) => {
  // Clear the JWT cookie — the token itself will expire naturally,
  // but clearing it prevents re-use from the browser's cookie jar.
  res.clearCookie('token')
  res.clearCookie('csrfSecret')
  res.redirect('/login')
})

module.exports = router
