/*
 * middleware/requireAuth.js — JWT authentication gate
 *
 * AUTHENTICATION DESIGN:
 *   JWTs are stored in an HttpOnly cookie named "token".
 *   HttpOnly means JavaScript running in the page cannot read this cookie,
 *   which blocks XSS-based token theft (an attacker's injected script cannot
 *   call document.cookie and exfiltrate the JWT).
 *
 *   The cookie is also set SameSite=Strict so the browser will not attach it
 *   to cross-site requests at all — this is a first line of CSRF defense on
 *   top of the explicit CSRF token check in csrf.js.
 *
 *   Secure=true is set when NODE_ENV=production so the cookie is only sent
 *   over HTTPS in production.
 *
 * FAIL-FAST:
 *   If the cookie is missing or the JWT signature is invalid / expired, we
 *   redirect to /login immediately.  We do NOT leak whether the user exists
 *   or any other detail — just redirect.
 */

const jwt = require('jsonwebtoken')

function requireAuth(req, res, next) {
  const token = req.cookies.token

  // No cookie at all — redirect silently (no leak of why)
  if (!token) {
    return res.redirect('/login')
  }

  try {
    // jwt.verify throws if signature is bad or token is expired
    const payload = jwt.verify(token, process.env.JWT_SECRET)

    // Attach only the fields we need so routes don't depend on JWT internals
    req.user = { id: payload.sub, username: payload.username }
    next()
  } catch {
    // Invalid or expired token — clear it and redirect
    res.clearCookie('token')
    res.redirect('/login')
  }
}

module.exports = requireAuth
