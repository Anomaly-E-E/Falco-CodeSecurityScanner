# FalcoAI

AI code security scanner. Paste code and get every vulnerability back with its exact line, severity, CWE / OWASP Top 10 tags and a ready-to-use fix shown next to the original.

**Python · JavaScript / Node.js · Java · C/C++**

## Highlights

- Line-level findings, highlighted in your code
- Side-by-side fixes with one-click copy
- Validated AI output, so a bad Gemini reply never shows up as a clean scan
- Accounts with email verification, JWT and bcrypt
- 10 free credits, 1 per scan, refunded if a scan fails
- Rate limiting, scan history and a no-signup demo at `/demo`

**Stack:** React 18 + Vite · Node.js + Express 5 · PostgreSQL (Supabase) · Google Gemini

## Run it locally

Needs Node.js 20+, a Supabase project and a Gemini API key.

```bash
# backend (port 5000)
cd backend && npm install && npm run dev

# frontend (port 5173, proxies /api to the backend)
cd frontend && npm install && npm run dev
```

Create `backend/.env` (git-ignored):

```
PORT=5000
NODE_ENV=development
SUPABASE_URL=
SUPABASE_SERVICE_KEY=
JWT_SECRET=            # random string, 32+ characters
GEMINI_API_KEY=
FRONTEND_URL=http://localhost:5173
```

In development, verification emails are printed to the backend console. Open the link from there.

<details>
<summary>Database tables</summary>

- `users`: `id`, `email`, `password_hash`, `verification_token`, `is_verified`, `credits`, `created_at`
- `scans`: `id`, `user_id`, `language`, `code_length`, `status`, `vulnerabilities_count`, `scan_result` (jsonb), `created_at`

</details>

## Tests

```bash
cd backend
npm test        # unit tests, no API key needed
npm run eval    # scans the vulnerable samples in evals/ and reports what was caught (uses Gemini quota)
```

## License

See [LICENSE](LICENSE).
