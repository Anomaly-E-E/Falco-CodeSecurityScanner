# FalcoAI

An AI-powered code security scanner. Paste code, and FalcoAI sends it to Google Gemini, which looks for security vulnerabilities. Each finding comes back with a severity, the exact line, CWE and OWASP Top 10 tags, an explanation of how it could be exploited, and a suggested fix shown side by side with the original code.

## Features

- **Vulnerability scanning** for Python, JavaScript, Java and C/C++
- **Line highlighting**: flagged lines are marked in your code
- **Severity breakdown**: High / Medium / Low counts with sorting
- **Suggested fixes**: original and fixed code side by side, with a copy button
- **CWE and OWASP Top 10 tags** on every finding
- **Strict JSON output**: Gemini's response is validated, so a bad AI reply can't crash the app or show up as a false "clean" scan
- **Accounts**: register, email verification, JWT login, bcrypt password hashing
- **Credit system**: 10 free credits, 1 per scan, refunded if the scan fails
- **Rate limiting** on login/register and on scans
- **Scan history** with a detail page for every past scan
- **Demo mode** at `/demo`: try example results without signing up
- **Evaluation suite**: deliberately vulnerable samples plus a script that measures how many issues FalcoAI catches

## Tech stack

| Layer | Tech |
| --- | --- |
| Frontend | React 18, React Router, Vite, plain CSS |
| Backend | Node.js, Express 5 |
| Database | PostgreSQL (hosted on Supabase) |
| AI | Google Gemini (`@google/generative-ai`) |
| Security | JWT, bcrypt, helmet, express-rate-limit, CORS |

## Running it locally

You need Node.js 20+, a Supabase project, and a Gemini API key.

**1. Backend**

```bash
cd backend
npm install
```

Create `backend/.env` (it is git-ignored) with:

```
PORT=5000
NODE_ENV=development
SUPABASE_URL=
SUPABASE_SERVICE_KEY=
JWT_SECRET=            # long random string, 32+ characters
GEMINI_API_KEY=
FRONTEND_URL=http://localhost:5173
```

Then start it:

```bash
npm run dev        # or: npm start
```

In development, verification emails are printed to the backend console instead of being sent. Open the link from there to verify your account.

**2. Frontend**

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. Vite proxies `/api` requests to the backend on port 5000.

**Database tables** (Supabase):

- `users`: `id`, `email`, `password_hash`, `verification_token`, `is_verified`, `credits`, `created_at`
- `scans`: `id`, `user_id`, `language`, `code_length`, `status`, `vulnerabilities_count`, `scan_result` (jsonb), `created_at`

## Tests and evaluation

```bash
cd backend
npm test           # unit tests: AI response parser, validation, language detection, JWT (no API key needed)
npm run eval       # runs FalcoAI on backend/evals/samples and reports what it caught (uses Gemini quota)
```

## Project structure

```
backend/
  server.js              Express app, middleware, routes
  src/routes/            /api/auth and /api/scans
  src/controllers/       request handlers (auth, scans, credits)
  src/services/          Gemini prompt + call, email
  src/utils/             findings parser, JWT, bcrypt, validation
  src/Middleware/        auth check, rate limits
  test/                  unit tests
  evals/                 vulnerable samples + evaluation script
frontend/
  src/pages/             Dashboard, ScanDetail, Demo, auth pages
  src/components/        editor, code view, result cards, history
  src/api/client.js      fetch wrapper that adds the JWT
```

## License

See [LICENSE](LICENSE).
