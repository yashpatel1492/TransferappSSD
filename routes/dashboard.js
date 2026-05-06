/*
 * routes/dashboard.js — Show the logged-in user's gem balances + transfer history
 *
 * XSS DEFENSE:
 *   All user-controlled data (username, gem quantities, transfer history) is
 *   passed to EJS via res.render() and output with <%= %> (auto-escaped).
 *   EJS converts < > " & to their HTML entities so a username like
 *   "<script>alert(1)</script>" renders as visible text, not executable code.
 *
 * SQL INJECTION DEFENSE:
 *   Every DB query uses a prepared statement with bound parameters (?).
 *   req.user.id comes from the verified JWT payload (not from req.body/query),
 *   but we still use parameterized queries as a defense-in-depth measure.
 */

const express      = require('express')
const requireAuth  = require('../middleware/requireAuth')
const { attachCsrf } = require('../middleware/csrf')
const { getDb, GEM_TYPES } = require('../db/database')

const router = express.Router()

const GEM_EMOJI = {
  ruby:     '🔴',
  sapphire: '🔵',
  emerald:  '🟢',
  topaz:    '🟡',
  amethyst: '🟣',
  diamond:  '💎',
}

router.get('/dashboard', requireAuth, attachCsrf, (req, res) => {
  const db = getDb()

  // Parameterized: req.user.id is bound, not interpolated
  const gems = db.prepare(
    'SELECT gem_type, quantity FROM gems WHERE user_id = ? ORDER BY gem_type'
  ).all(req.user.id)

  // Fetch last 10 transfers involving this user (sent or received)
  const history = db.prepare(`
    SELECT
      t.gem_type,
      t.quantity,
      t.created_at,
      sender.username   AS from_username,
      receiver.username AS to_username
    FROM transfers t
    JOIN users sender   ON sender.id   = t.from_user_id
    JOIN users receiver ON receiver.id = t.to_user_id
    WHERE t.from_user_id = ? OR t.to_user_id = ?
    ORDER BY t.created_at DESC
    LIMIT 10
  `).all(req.user.id, req.user.id)

  res.render('dashboard', {
    user:       req.user,
    gems,
    GEM_EMOJI,
    GEM_TYPES,
    history,
    csrfToken:  res.locals.csrfToken,
  })
})

module.exports = router
