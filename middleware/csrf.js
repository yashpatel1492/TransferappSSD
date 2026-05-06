/*
 * middleware/csrf.js — Synchronizer Token Pattern (CSRF defense)
 *
 * CSRF ATTACK SUMMARY:
 *   A forged request from evil.com can trigger the user's browser to send
 *   their session cookie along with a crafted POST (e.g., transfer gems).
 *   Because the cookie is attached automatically by the browser, the server
 *   can't tell the real user from an attacker — unless we add a secret that
 *   the attacker cannot read from across origins.
 *
 * DEFENSE — SYNCHRONIZER TOKEN PATTERN:
 *   1. When a user loads a form, we generate a random token (csrfToken) and
 *      store it in their session-scoped cookie (csrfSecret, HttpOnly so JS
 *      can't read it).
 *   2. We embed the same token as a hidden field in every HTML form.
 *   3. On POST, we read both:
 *        - the hidden form field  (req.body._csrf)
 *        - the secret cookie      (req.cookies.csrfSecret)
 *      If they match, the request came from our own page (same-origin only
 *      can read the DOM; cross-origin cannot).  If they don't match, reject.
 *
 * WHY THIS WORKS:
 *   evil.com cannot read the hidden field value (blocked by SOP), so it
 *   cannot forge a matching _csrf value in its POST body.
 *
 * NOTE: SameSite=Strict on the auth cookie is an additional layer, but we
 *       still implement this token because SameSite is not universally
 *       supported in older browsers.
 */

const { randomBytes } = require('crypto')

// Attach a fresh CSRF token to res.locals so every EJS template can use it.
// Also set/refresh the csrfSecret cookie that the validator will check.
function attachCsrf(req, res, next) {
  // Reuse an existing secret if available so refresh doesn't invalidate
  // open tabs. Generate a new one only when the cookie is absent.
  let secret = req.cookies.csrfSecret
  if (!secret) {
    secret = randomBytes(24).toString('hex')
    res.cookie('csrfSecret', secret, {
      httpOnly: true,                                    // JS cannot read this
      sameSite: 'Strict',
      secure: process.env.NODE_ENV === 'production',
    })
  }

  // The token embedded in the form is the same value as the secret.
  // A more hardened implementation would HMAC the secret; for this
  // assignment the direct comparison is sufficient.
  res.locals.csrfToken = secret
  next()
}

// Validate that the hidden _csrf field in the POST body matches the cookie.
function verifyCsrf(req, res, next) {
  const bodyToken   = req.body._csrf
  const cookieToken = req.cookies.csrfSecret

  // Both must be present and identical
  if (!bodyToken || !cookieToken || bodyToken !== cookieToken) {
    // 403 — do not redirect (attacker would follow redirects)
    return res.status(403).render('error', {
      message: 'Invalid or missing CSRF token. Please go back and try again.',
    })
  }
  next()
}

module.exports = { attachCsrf, verifyCsrf }
