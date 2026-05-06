# 💎 Gem Vault

**CMSI 662 — Secure Software Development, Homework #5**
LMU · Spring 2026

A secure web application where users collect and transfer gems (Ruby, Sapphire, Emerald, Topaz, Amethyst, Diamond). Built with Express + SQLite + EJS, demonstrating defense against XSS, CSRF, SQL Injection, User Enumeration, and more.

---

## Running the App

### Prerequisites
- Node.js 18+

### Setup

```bash
# 1. Install dependencies
npm install

# 2. Create your .env file
cp .env.example .env
# Edit .env and set JWT_SECRET to a long random string

# 3. Start the server
npm run dev        # hot-reload with nodemon
# or
npm start          # production

# 4. Open in browser
# http://127.0.0.1:3000
```

The SQLite database (`db/gemvault.db`) is created automatically on first run.

---

## Features

| Feature | Description |
|---|---|
| Register | Create an account; password hashed with pbkdf2 + unique salt |
| Login | Authenticated via JWT stored in HttpOnly cookie |
| My Vault | View gem balances with animated card entrance |
| Transfer | Send gems to another user; CSRF-protected, SQL-injection safe |
| History | Last 10 transfers shown on dashboard |
| Logout | Clears JWT + CSRF cookies |

---

## Security Features

### 1. Password Storage — PBKDF2 + Salt
- Passwords are **never stored in plaintext**.
- Each user gets a **32-byte random salt** generated with `crypto.randomBytes`.
- The password is derived with **PBKDF2-SHA256, 310,000 iterations** (NIST SP 800-132).
- The hex hash and hex salt are stored in the database.
- See: `routes/auth.js` → `hashPassword()`

### 2. Authentication — JWT in HttpOnly Cookie
- After login/register, a **signed JWT** is issued via `jsonwebtoken`.
- Stored in an **HttpOnly cookie**: JavaScript on the page cannot read it, blocking XSS-based token theft.
- Cookie is also **SameSite=Strict**: the browser will not attach it to cross-site requests.
- See: `routes/auth.js` → `issueJwt()`, `middleware/requireAuth.js`

### 3. XSS Prevention
- All user-controlled output is rendered with EJS `<%= %>` which **auto-escapes** `< > " &` to HTML entities.
- **Content Security Policy** (via Helmet) sets `script-src 'self'` — no inline scripts, no `eval()`, no external scripts allowed by the browser.
- No `innerHTML` in client JS is ever set to user-supplied data.
- See: `server.js` → Helmet CSP config, all `.ejs` templates

### 4. CSRF Prevention — Synchronizer Token Pattern
- Every state-changing form includes a hidden `_csrf` field.
- The token is a **32-byte random hex** value stored in an HttpOnly `csrfSecret` cookie.
- On POST, `middleware/csrf.js` → `verifyCsrf()` checks that the form field matches the cookie.
- A cross-origin attacker cannot read the DOM to learn the token (Same-Origin Policy).
- Logout is also a POST form (a GET logout is CSRF-vulnerable via `<img>` tags).
- See: `middleware/csrf.js`

### 5. SQL Injection Prevention — Parameterized Queries
- Every database query uses `better-sqlite3`'s prepared statement API with `?` placeholders.
- User input is **never concatenated** into a SQL string.
- `gem_type` is additionally validated against a **whitelist** (`GEM_TYPES`) before reaching the DB.
- See: all `db.prepare(...).get/run/all(userInput)` calls throughout `routes/`

### 6. User Enumeration Defense
- Login returns `"Invalid username or password."` for both "no such user" and "wrong password".
- **Timing equalization**: when the username doesn't exist we still run the full pbkdf2 derivation (against a dummy hash) so response time is identical.
- **`crypto.timingSafeEqual`** is used for the hash comparison to prevent bit-by-bit timing leaks.
- See: `routes/auth.js` → POST `/login`

### 7. Input Validation (Fail-Fast)
- Usernames: `/^[a-zA-Z0-9_]{3,30}$/` — validated before any DB operation.
- Passwords: 8–128 characters — validated before hashing.
- Transfer quantity: positive integer, 1–1000 — validated before DB write.
- Recipient username: same regex as above, also whitelisted against DB lookup.
- All validation is **server-side**; HTML5 `pattern`/`min`/`max` are cosmetic hints only.

### 8. Rate Limiting
- `/login` and `/register` are rate-limited to **15 requests per 15 minutes per IP** via `express-rate-limit`.
- Slows brute-force and credential-stuffing attacks.

### 9. Atomic Transfers
- Gem debit (sender) and credit (recipient) happen inside a **single SQLite transaction** — no partial state is possible.
- The `CHECK (quantity >= 0)` DB constraint is a last-resort guard against overdraft bugs.

---

## Project Structure

```
gem-vault/
├── server.js              # Express entry point, Helmet, rate limiting
├── package.json
├── .env.example           # Copy to .env and fill in JWT_SECRET
├── db/
│   ├── schema.sql         # Table definitions
│   └── database.js        # SQLite singleton, GEM_TYPES whitelist
├── middleware/
│   ├── requireAuth.js     # JWT cookie validation
│   └── csrf.js            # CSRF token attach + verify
├── routes/
│   ├── auth.js            # /register, /login, /logout
│   ├── dashboard.js       # /dashboard
│   └── transfer.js        # /transfer
├── views/                 # EJS templates (auto-escape via <%=)
│   ├── login.ejs
│   ├── register.ejs
│   ├── dashboard.ejs
│   ├── transfer.ejs
│   └── error.ejs
└── public/
    └── style.css          # Dark gem-themed UI + animations
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Server | Node.js + Express |
| Database | SQLite via `better-sqlite3` |
| Templates | EJS (server-side rendering, auto-escaping) |
| Auth | `jsonwebtoken` (JWT) |
| Security headers | `helmet` |
| Rate limiting | `express-rate-limit` |
| Crypto | Node built-in `crypto` (pbkdf2, randomBytes, timingSafeEqual) |
