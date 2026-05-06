/*
 * routes/transfer.js — Transfer gems between users
 *
 * CSRF DEFENSE:
 *   POST /transfer is protected by verifyCsrf (synchronizer token pattern).
 *   The form includes a hidden _csrf field; the middleware validates it against
 *   the csrfSecret cookie.  A forged cross-site POST cannot read the DOM to
 *   obtain the token, so it will always fail the check (403).
 *
 * SQL INJECTION DEFENSE:
 *   All DB statements use ? placeholders.  The recipient username comes from
 *   req.body — it is bound as a parameter, never concatenated into SQL.
 *   gem_type is validated against a whitelist (GEM_TYPES array) before it is
 *   ever used in a query — even though the query is parameterized, we also
 *   whitelist to ensure no unexpected value reaches the DB layer.
 *
 * XSS DEFENSE:
 *   Error and success messages are passed to EJS and rendered with <%=
 *   (auto-escaped).  No user input is reflected as raw HTML.
 *
 * USER ENUMERATION DEFENSE:
 *   If the recipient username does not exist we return "Recipient not found"
 *   rather than confirming any account detail.  We deliberately do NOT say
 *   "no account with that username" vs "you can't send to yourself" in a way
 *   that leaks information — all recipient-lookup failures use the same message.
 *
 * VALIDATION (fail-fast):
 *   All inputs are validated at the top of the handler before any DB work:
 *     - gem_type must be in the whitelist
 *     - quantity must be a positive integer ≤ 1000 per transfer
 *     - recipient must not be the sender
 *   We reject early and clearly so invalid input never reaches business logic.
 *
 * TRANSACTION:
 *   The debit (sender) and credit (recipient) happen inside a single SQLite
 *   transaction so they are atomic — we can't debit without crediting, and
 *   vice versa.  The CHECK constraint (quantity >= 0) on the gems table acts
 *   as a database-level guard against overdraft.
 */

const express    = require('express')
const requireAuth  = require('../middleware/requireAuth')
const { attachCsrf, verifyCsrf } = require('../middleware/csrf')
const { getDb, GEM_TYPES } = require('../db/database')

const router = express.Router()

const MAX_TRANSFER = 1000

// ─── GET /transfer ────────────────────────────────────────────────────────────

router.get('/transfer', requireAuth, attachCsrf, (req, res) => {
  res.render('transfer', {
    user:      req.user,
    GEM_TYPES,
    error:     null,
    success:   null,
    csrfToken: res.locals.csrfToken,
    // Pre-fill recipient from query string if provided (e.g. from dashboard link)
    prefill:   { recipient: req.query.to || '', gemType: req.query.gem || '' },
  })
})

// ─── POST /transfer ───────────────────────────────────────────────────────────

router.post('/transfer', requireAuth, attachCsrf, verifyCsrf, (req, res) => {
  const sendError = (msg) =>
    res.render('transfer', {
      user:      req.user,
      GEM_TYPES,
      error:     msg,
      success:   null,
      csrfToken: res.locals.csrfToken,
      prefill:   { recipient: req.body.recipient || '', gemType: req.body.gem_type || '' },
    })

  // ── Input extraction ──
  const recipient = (req.body.recipient || '').trim()
  const gemType   = (req.body.gem_type  || '').trim().toLowerCase()
  const quantity  = parseInt(req.body.quantity, 10)

  // ── VALIDATION (fail-fast) ──

  // gem_type whitelist: only known gem names accepted
  // This prevents unexpected values from reaching the DB even though the
  // query is parameterized — defense in depth
  if (!GEM_TYPES.includes(gemType)) {
    return sendError('Invalid gem type.')
  }

  // Quantity must be a whole positive number within the per-transfer cap
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > MAX_TRANSFER) {
    return sendError(`Quantity must be between 1 and ${MAX_TRANSFER}.`)
  }

  // Recipient username basic format check
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(recipient)) {
    return sendError('Recipient not found.')
  }

  // Cannot send to yourself
  if (recipient.toLowerCase() === req.user.username.toLowerCase()) {
    return sendError('You cannot transfer gems to yourself.')
  }

  const db = getDb()

  // Parameterized lookup — recipient name is bound, not concatenated
  const recipientUser = db.prepare('SELECT id FROM users WHERE username = ?').get(recipient)
  if (!recipientUser) {
    // USER ENUMERATION DEFENSE: same message regardless of why lookup failed
    return sendError('Recipient not found.')
  }

  // Fetch sender's current balance for this gem type
  const senderGem = db.prepare(
    'SELECT quantity FROM gems WHERE user_id = ? AND gem_type = ?'
  ).get(req.user.id, gemType)

  if (!senderGem || senderGem.quantity < quantity) {
    return sendError(`Insufficient ${gemType}s to complete this transfer.`)
  }

  // ── Atomic transfer transaction ──
  // Both the debit and credit happen in one transaction — they either both
  // succeed or both roll back.  The CHECK (quantity >= 0) in the schema is a
  // safety net but we pre-check above to give a clear error message.
  const doTransfer = db.transaction(() => {
    // Debit sender — parameterized
    db.prepare(
      'UPDATE gems SET quantity = quantity - ? WHERE user_id = ? AND gem_type = ?'
    ).run(quantity, req.user.id, gemType)

    // Credit recipient — parameterized
    db.prepare(
      'UPDATE gems SET quantity = quantity + ? WHERE user_id = ? AND gem_type = ?'
    ).run(quantity, recipientUser.id, gemType)

    // Record audit log entry — parameterized
    db.prepare(
      'INSERT INTO transfers (from_user_id, to_user_id, gem_type, quantity) VALUES (?, ?, ?, ?)'
    ).run(req.user.id, recipientUser.id, gemType, quantity)
  })

  doTransfer()

  res.render('transfer', {
    user:      req.user,
    GEM_TYPES,
    error:     null,
    success:   `Successfully sent ${quantity} ${gemType}(s) to ${recipient}!`,
    csrfToken: res.locals.csrfToken,
    prefill:   { recipient: '', gemType: '' },
  })
})

module.exports = router
