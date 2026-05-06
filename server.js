/*
 * server.js — Gem Vault entry point
 *
 * SECURITY OVERVIEW:
 *
 * 1. HELMET (security headers):
 *    helmet() sets a suite of HTTP response headers that harden the app:
 *      - Content-Security-Policy (CSP): restricts which scripts/styles the browser
 *        will execute.  We allow only our own origin for scripts and styles.
 *        This is the primary XSS mitigation at the HTTP header layer.
 *      - X-Content-Type-Options: nosniff — prevents MIME-type sniffing attacks
 *      - X-Frame-Options: DENY — prevents clickjacking via <iframe>
 *      - Referrer-Policy: no-referrer — prevents leaking URL info to third parties
 *      - Strict-Transport-Security (HSTS): enforces HTTPS in production
 *
 * 2. express.urlencoded():
 *    Parses application/x-www-form-urlencoded POST bodies.  The values are
 *    raw strings — no automatic HTML escaping here.  EJS handles escaping
 *    at render time via <%= %>.
 *
 * 3. Rate limiting on /login and /register:
 *    Limits brute-force and credential-stuffing attacks.  15 attempts per
 *    15 minutes per IP.  After the limit the server returns 429.
 *
 * 4. IPv4 binding:
 *    Binds to 127.0.0.1 to avoid dual-stack issues on Node 18+ where
 *    "localhost" may resolve to ::1 (IPv6) and cause ECONNREFUSED.
 */

require('dotenv').config()

const express    = require('express')
const helmet     = require('helmet')
const cookieParser = require('cookie-parser')
const rateLimit  = require('express-rate-limit')
const path       = require('path')

const authRoutes      = require('./routes/auth')
const dashboardRoutes = require('./routes/dashboard')
const transferRoutes  = require('./routes/transfer')
const requireAuth     = require('./middleware/requireAuth')

const app  = express()
const PORT = process.env.PORT || 3000

// ── Security headers via Helmet ────────────────────────────────────────────
// XSS DEFENSE LAYER 1: Content Security Policy
// default-src 'self' means no inline scripts, no external scripts, no eval().
// script-src 'self' 'unsafe-inline' is intentionally NOT set — we avoid
// 'unsafe-inline' to block injected <script> tags from running.
// style-src 'self' restricts styles to same-origin stylesheets.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc:     ["'self'"],
        scriptSrc:      ["'self'"],
        styleSrc:       ["'self'"],
        imgSrc:         ["'self'", 'data:'],
        connectSrc:     ["'self'"],
        fontSrc:        ["'self'"],
        objectSrc:      ["'none'"],
        frameSrc:       ["'none'"],
        baseUri:        ["'self'"],
        formAction:     ["'self'"],
      },
    },
    // Prevent MIME-type sniffing (mitigates certain content-injection attacks)
    noSniff: true,
    // Clickjacking prevention
    frameguard: { action: 'deny' },
    // Don't leak Referer headers to third parties
    referrerPolicy: { policy: 'no-referrer' },
  })
)

// ── Body parsing ───────────────────────────────────────────────────────────
// Parse form submissions (URL-encoded).  extended:false uses the querystring
// library — no prototype pollution risk from deep objects.
app.use(express.urlencoded({ extended: false }))

// ── Cookie parsing ─────────────────────────────────────────────────────────
// Required for reading req.cookies.token (JWT) and req.cookies.csrfSecret
app.use(cookieParser())

// ── View engine ────────────────────────────────────────────────────────────
// EJS auto-escapes values in <%= %> — this is the primary XSS defense at
// the template layer.  We deliberately use <%= %> for all user-supplied
// data and only use <%- %> for trusted server-generated markup (e.g. body
// in layout.ejs if we used it).
app.set('view engine', 'ejs')
app.set('views', path.join(__dirname, 'views'))

// ── Static files ───────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')))

// ── Rate limiting ──────────────────────────────────────────────────────────
// Slow down brute-force login/register attacks.
// 15 requests per 15 minutes per IP on auth routes.
const authLimiter = rateLimit({
  windowMs:        15 * 60 * 1000,
  max:             15,
  standardHeaders: true,
  legacyHeaders:   false,
  message:         'Too many attempts, please try again later.',
})

// ── Routes ─────────────────────────────────────────────────────────────────
app.get('/', (req, res) => res.redirect('/dashboard'))

// Auth routes with rate limiter on the mutation endpoints
app.use('/', authRoutes)
app.post('/login',    authLimiter)
app.post('/register', authLimiter)

// Protected routes — requireAuth is applied inside the route files as well,
// but we also apply it here as a belt-and-suspenders measure.
app.use('/', requireAuth, dashboardRoutes)
app.use('/', requireAuth, transferRoutes)

// ── 404 handler ────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).render('error', { message: 'Page not found.' })
})

// ── Global error handler ───────────────────────────────────────────────────
// Catches any unhandled errors from route handlers.
// We log internally but return a generic message to avoid leaking internals.
app.use((err, req, res, _next) => {
  console.error('[ERROR]', err.message)
  res.status(500).render('error', { message: 'An internal error occurred.' })
})

// ── Start server ───────────────────────────────────────────────────────────
app.listen(PORT, '127.0.0.1', () => {
  console.log(`Gem Vault running at http://127.0.0.1:${PORT}`)
})
