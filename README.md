# PhishGuard — Phishing URL Risk Analyzer

A complete, production-ready full-stack web application that analyzes URLs for phishing indicators, stores every scan in a per-user history, and protects access with secure cookie-based authentication.

Built with **Node.js, Express, cors, and vanilla HTML/CSS/JS**. Persistence uses a local JSON file through Node's built-in `fs` module, so there are no native build steps or SQLite issues on Windows or Render.

## Features

- **URL risk analysis** — validates `http`/`https` URLs and scores them from 0 to 100 using explainable heuristics: raw IP hosts, private networks, URL shorteners, punycode/IDN homographs, brand impersonation, high-risk TLDs, credential-harvesting keywords, suspicious query parameters, open redirects, encoded/obfuscated URLs, executable downloads, unencrypted HTTP, and more.
- **Risk levels** — Safe (0–14), Low (15–34), Medium (35–54), High (55–79), Critical (80–100).
- **Recommendations** — every result includes prioritized, signal-specific guidance.
- **Secure authentication** — registration, login, logout, and session restore. Passwords are hashed with `scrypt` and per-user salts; sessions are opaque random tokens stored only as SHA-256 hashes in `HttpOnly`, `SameSite=Lax` cookies (with `Secure` in production).
- **Protected dashboard** — `/dashboard` redirects unauthenticated visitors to the login screen, and every scan API requires a valid session.
- **Per-user history** — search, filter by risk level or review status, sort, paginate, update review status (New / Reviewed / Dismissed), view details, and delete scans. Users can only see and modify their own records.
- **Responsive white-theme UI** — mobile-friendly dashboard, accessible forms, loading/empty/error states, toasts, and a delete confirmation dialog.
- **No live page fetching** — analysis is purely heuristic and never requests the submitted URL, avoiding SSRF and keeping scans fast.

## Project Structure

```
phishing-url-risk-analyzer/
├── package.json
├── .gitignore
├── README.md
├── server.js          # Express API, auth, analysis engine, JSON persistence
├── public/
│   └── index.html     # Complete responsive frontend (CSS + vanilla JS inline)
└── data.json          # Auto-created on first start (ignored by git)
```

## Run Locally

Requires **Node.js 18 or newer**.

```bash
npm install
npm start
```

Open **http://localhost:3000**.

On first start, `data.json` is created automatically with realistic sample scans and a demo account:

| Email | Password |
| --- | --- |
| `demo@example.com` | `Demo@1234` |

The login screen also has a **Use demo account** button. To reset local data, stop the server and delete `data.json`; it will be recreated on the next start.

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port (Render sets this automatically). |
| `NODE_ENV` | unset | Set to `production` on Render for secure cookies and HSTS. |
| `COOKIE_SECURE` | follows `NODE_ENV` | Force `true`/`false` for the session cookie's `Secure` flag. |
| `CORS_ORIGIN` | same-origin / reflected | Comma-separated allowed frontend origins when hosting the UI separately. |
| `DATA_FILE` | `./data.json` | Path to the JSON data file (use a Render persistent disk path in production). |
| `DEMO_PASSWORD` | `Demo@1234` | Password used only when seeding a brand-new data file. |

## API Endpoints

All request and response bodies are JSON. Authentication uses the `pua_session` cookie set by register/login. Protected routes return `401` when the session is missing, expired, or logged out.

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Health check: `{ "status": "ok" }`. |
| `POST` | `/api/auth/register` | No | Create an account and sign in. Body: `{ name, email, password }`. |
| `POST` | `/api/auth/login` | No | Sign in. Body: `{ email, password }`. |
| `POST` | `/api/auth/logout` | Cookie (optional) | Invalidate the server-side session and clear the cookie. |
| `GET` | `/api/auth/me` | Yes | Return the signed-in user. |
| `POST` | `/api/analyze` | Yes | Analyze and store a URL. Body: `{ url }`. Returns `201` with `{ analysis }`. |
| `GET` | `/api/analyses` | Yes | List the signed-in user's scans. Query: `q`, `riskLevel`, `status`, `sort`, `page`, `limit`. Returns `{ items, pagination, summary, filters }`. |
| `GET` | `/api/analyses/:id` | Yes | Get one owned scan. |
| `PATCH` | `/api/analyses/:id` | Yes | Update review status. Body: `{ status: "new" \| "reviewed" \| "dismissed" }`. |
| `DELETE` | `/api/analyses/:id` | Yes | Delete an owned scan. |

### Query Parameters for `GET /api/analyses`

- `q` — case-insensitive search across URL, hostname, summary, risk level, and status.
- `riskLevel` — `Safe`, `Low`, `Medium`, `High`, `Critical`, or `all`.
- `status` — `new`, `reviewed`, `dismissed`, or `all`.
- `sort` — `newest` (default), `oldest`, `risk_desc`, `risk_asc`.
- `page` — positive integer (default `1`).
- `limit` — integer 1–50 (default `10`).

### Example API Flow

```bash
# Register (saves the session cookie)
curl -i -c cookies.txt -H "Content-Type: application/json" \
  -d '{"name":"Alex Analyst","email":"alex@example.com","password":"StrongPass1"}' \
  http://localhost:3000/api/auth/register

# Analyze a URL
curl -s -b cookies.txt -H "Content-Type: application/json" \
  -d '{"url":"http://paypal-secure-login.xyz/verify-account"}' \
  http://localhost:3000/api/analyze

# List history
curl -s -b cookies.txt "http://localhost:3000/api/analyses?riskLevel=High&status=new&sort=risk_desc"

# Logout
curl -s -b cookies.txt -X POST http://localhost:3000/api/auth/logout
```

## Render Deployment

1. Push this folder to a GitHub repository.
2. In Render, choose **New → Web Service** and connect the repository.
3. Use these settings:
   - **Runtime:** Node
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
4. Add environment variables if needed: `NODE_ENV=production` (Render sets this by default), and optionally `CORS_ORIGIN` and `DEMO_PASSWORD`.
5. Deploy. Render provides HTTPS, so the session cookie is automatically marked `Secure`.

### Persistence on Render

Render's default filesystem is **ephemeral**: `data.json` is lost on every deploy or restart. For durable production history:

- Attach a **Render Persistent Disk** to the service (for example, mounted at `/var/data`), then set `DATA_FILE=/var/data/data.json`. The app creates the file and sample records there on first start.
- Run a **single instance** when using the JSON file. For multiple instances or larger scale, replace the JSON persistence layer with PostgreSQL/Supabase while keeping the same API contract.

The seeded demo account is intended for evaluation. Before exposing a real deployment, set a strong `DEMO_PASSWORD` before the first start, or remove the demo user from `data.json` after seeding.

## Security Notes

- Passwords: `crypto.scryptSync` with a unique 16-byte salt per user; verification uses `timingSafeEqual`.
- Sessions: 32-byte random tokens, stored only as SHA-256 hashes, 7-day expiry, maximum 10 active sessions per user, server-side invalidation on logout.
- Cookies: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` in production.
- CSRF: state-changing requests with a cross-origin `Origin` header are rejected unless the origin is same-origin or listed in `CORS_ORIGIN`.
- Rate limiting: in-memory per-IP limits on auth and analysis endpoints.
- Validation: strict input checks on auth fields, URL length/scheme/hostname, status values, filters, and pagination.
- Ownership: every scan lookup, update, and delete is scoped to the authenticated user's ID.
- Headers: CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and HSTS in production.
- The analyzer never fetches submitted URLs and never executes their content.

## Acceptance Checklist

- [x] Register and sign in with secure cookie sessions.
- [x] Protected dashboard and API routes.
- [x] Analyze URLs with validation, risk score, risk level, signals, and recommendations.
- [x] Persistent per-user scan history with search, filters, sorting, pagination, status updates, and delete.
- [x] Logout invalidates the session server-side and clears the cookie.
- [x] `GET /health` returns `{ "status": "ok" }`.
- [x] Runs locally with `npm install && npm start` and deploys as a Render Node Web Service.
"# L2-Exam" 
#   L 2 - E x a m  
 #   U R L - i n d i t i f a c t i o n  
 