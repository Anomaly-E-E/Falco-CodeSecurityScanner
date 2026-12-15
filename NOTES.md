# FalcoAI — Notes

## How the project is structured

```
backend/                Node.js + Express API
  server.js             app setup, middleware, routes
  src/config/           Supabase client (Postgres)
  src/Middleware/       JWT auth middleware
  src/routes/           /api/auth and /api/scans routers
  src/controllers/      request handlers (auth, scans, credits)
  src/services/         Gemini call + email
  src/utils/            jwt, bcrypt, input validation
frontend/               React + Vite (restored from commit 972e2ec, it was removed on main)
  src/api/client.js     fetch wrapper, adds the JWT header
  src/context/          AuthContext (current user + credits)
  src/pages/            Login, Register, VerifyEmail, Dashboard, ScanDetail
  src/components/       editor, result cards, history table, badges
```

## Request flow (frontend → Gemini → back)

1. User pastes code in the Dashboard and clicks scan.
2. `api.post('/scans/analyze', { code })` sends it with `Authorization: Bearer <jwt>`. Vite proxies `/api` to `localhost:5000`.
3. `authMiddleware` verifies the JWT and puts `{ userId, email }` on `req.user`.
4. `scanController.analyzeScan` validates the code, detects the language, checks the user has credits and deducts 1 credit **before** calling the AI.
5. `scanService.analyzeCode` builds a prompt and calls Gemini.
6. The text response is parsed into an array of findings.
7. The scan is saved to the `scans` table (findings stored as JSON in `scan_result`).
8. The controller returns the findings and remaining credits. If anything in steps 5–7 throws, the credit is refunded.
9. The frontend renders a summary and one card per vulnerability.

## Bugs, rough spots and unfinished parts (found before changing anything)

### Broken
- `ProtectedRoute` has the auth check commented out "for testing" — every page is reachable without logging in.
- Frontend calls `GET /api/auth/me` but the backend has no such route. On every page load the 404 clears the token, so refreshing logs you out, and `refreshCredits` never works.
- `ScanDetail` calls `GET /api/scans/:id`, but `getScanById` is never registered in `scanRoutes`, so clicking a history row always fails.
- `api/client.js` treats every 401 as an expired session and redirects — a wrong password on login redirects instead of showing the error.
- `CodeEditor` uses an undefined `overLimit` in `onBlur` → ReferenceError when the editor loses focus.
- `ScanHistoryTable` refresh after a new scan does nothing when you're already on page 1 (`setPage(1)` is a no-op).
- Forgot / Reset Password pages call `/auth/forgot-password` and `/auth/reset-password`, which don't exist.
- If Gemini returns anything that isn't a clean JSON array, `parseAIResponse` returns `[]` — the scan says "clean" and still charges a credit. For a security tool that's a silent false negative.

### Security
- **Rate limiting is not actually used.** `express-rate-limit` is installed but never wired in.
- `cors()` allows every origin.
- The code length limit was removed "for testing" — anyone can send huge payloads to Gemini.
- Debug logs print part of the JWT (`authMiddleware`) and part of the email verification token (`verifyEmail`), plus emails on every login attempt.
- `frontend/.env.local` was committed in past history (commit 972e2ec and earlier). Check whether it held anything sensitive; if it did, rotate it. History wasn't rewritten.

### Rough / unfinished
- Verification link is hardcoded to `http://localhost:3000`, but the frontend runs on 5173.
- Production email sending is a stub — it logs and returns success but never sends anything.
- Verification tokens never expire, even though the email says "expires in 24 hours".
- `detectLanguage` + the "unknown language" check is duplicated in the controller and the service.
- The submitted code isn't stored (only `code_length`), so old scans can't show line highlighting.
- `mockData.js` is never used.
- `test-gemini.js` is a manual script, not a test.
- README says PostgreSQL + Tailwind; the app uses Supabase (Postgres) and plain CSS/inline styles. Feature list is out of date.
- Lots of narrating comments and emoji console logs in the auth controller.

---

## What I changed and why

All work is on the `improvements` branch.

### Backend
- **Strict JSON from Gemini** (`scanService.js`, `utils/findings.js`). The request sets `responseMimeType: 'application/json'` and the prompt describes the exact fields. `parseFindings` validates the response: invalid JSON or a non-array **throws**, so the scan fails and the credit is refunded instead of showing a fake "clean" result. Bad individual items are fixed (unknown severity → MEDIUM, impossible line → null) or dropped (no type). The prompt sends the code with line numbers so the reported lines are accurate.
- **New fields per finding**: `cwe`, `owasp` (normalized to the 2021 Top 10 names), `vulnerableCode`, `fixedCode`. They live inside the existing `scan_result` JSON column, so **no database migration was needed**. Old scans still work because the UI falls back to the old `fix` text.
- **Rate limiting (added, it wasn't actually running before)**: 20 requests / 15 min on register, verify-email and login; 10 scans / minute. `/auth/me` is not on the auth limiter so normal page loads don't use up the login allowance.
- **Auth**: added `GET /api/auth/me` (the frontend already depended on it). The middleware now requires the `Bearer ` prefix. **Login now checks the password before the "not verified" check**. Before, anyone could find out an unverified email was registered without knowing its password. Correct-password behaviour is the same.
- **Credits**: unchanged logic: deduct before the AI call, refund if anything fails. A failed AI call now returns 502 instead of 500.
- **Scans**: `GET /api/scans/:id` is now registered, so the scan detail page works. 20,000 character limit on code, 100kb limit on request bodies (413 with a clean JSON error).
- **CORS** only allows `FRONTEND_URL`.
- **Logging**: removed logs that printed parts of JWTs, verification tokens, emails and user ids.
- **Email**: verification link uses `FRONTEND_URL` instead of the wrong port. Removed the unused password-reset email. The "expires in 24 hours" line was removed because tokens don't expire.
- **dotenv** is loaded once in `server.js` (and in the eval script) instead of in several files.
- **Removed** `test-gemini.js` (replaced by the eval suite) and `.env.example` (variables are listed in the README).
- **Secrets**: no hardcoded keys were found in the code. `backend/.env` holds the keys and is git-ignored, and a root `.gitignore` also ignores `.env*`.

### Frontend
- **Restored** the React app from commit `972e2ec` (it had been deleted on main).
- **Bugs fixed**: auth gate re-enabled; refresh no longer logs you out; wrong password shows an error instead of redirecting; editor no longer crashes on blur; history refreshes after a scan; VerifyEmail no longer sends its one-time token twice in dev; removed the Forgot/Reset Password pages that called endpoints that don't exist.
- **Loading and error states** on the dashboard, scan detail and history; friendly message on 429.
- **Results redesign**: severity breakdown (High/Medium/Low counts), result cards with CWE and OWASP tags (CWE links to MITRE), original vs fixed code side by side with a copy button, and a code view with line numbers that highlights flagged lines.
- **Demo mode** at `/demo`: public, no API calls, three precomputed sample scans, clearly labelled as precomputed.
- **Look**: dark neutral theme with one accent colour, rounded translucent panels, system font stack (no Google Fonts request), no emojis or decorative symbols, sentence-case labels. Theme lives in CSS variables in `frontend/src/index.css`.

### Evaluation suite
- `backend/evals/samples/`: small, deliberately vulnerable files (SQL injection, XSS, command injection, hardcoded password, buffer overflow, insecure pickle) plus one clean file.
- `backend/evals/expected.json` lists the expected CWE and line for each sample.
- `npm run eval` scans each sample and counts an expected issue as caught if a finding has the same CWE or is within 2 lines. It reports caught / total and any false positives on the clean file.

### QA and security pass
- Malformed input (non-string email/password/token, missing body, broken JSON) now returns 400 instead of crashing into a 500. Duplicate signups racing each other return 409.
- Login only treats "no such user" as wrong credentials; real database errors return 500 so they aren't hidden.
- JWTs are verified with `algorithms: ['HS256']` only.
- Security review found no XSS: AI output is rendered as plain text (no `dangerouslySetInnerHTML`), and the CWE link is built from digits only.
- Prompt injection: code can include text that tricks Gemini into reporting fake results. The damage is limited to that user's own scan: the validator only accepts known fields and the UI never executes anything. Scans are always filtered by `user_id`, so there's no access to other users' data.
- The JWT is kept in `localStorage`. That's simple but readable by any XSS; an httpOnly cookie would be safer if the app grows.
- If deployed behind a proxy (Render, Heroku, Nginx), add `app.set('trust proxy', 1)` or every user will share one rate-limit bucket.
- Eval suite now has 9 vulnerable samples + 1 clean one.
- Frontend handles old or odd scan data: severity and line are normalized in one helper (`utils/severity.js`), so lowercase/missing severity or a string line can't break counts, sorting or highlighting.
- Result cards are keyed by their original position, so re-sorting doesn't move a card's open/closed state to a different finding.
- The CWE tag only becomes a link when it contains a number. The copy button falls back to `execCommand` when the clipboard API isn't available (plain http).
- The scan detail page ignores late responses when you switch scans, so it can't show the wrong scan.
- Buttons have explicit `type`, and the login/register inputs have `autoComplete` so password managers work.

### Tests run
- `npm test` (backend): 29 unit tests pass (findings parser, validation, language detection, JWT).
- Backend smoke test on the final code with dummy env vars: `/health` 200, non-string login 400, malformed JSON 400, protected routes 401 without a token, rate-limit headers present (earlier run also confirmed the CORS header and 413 for oversized bodies).
- `npm run build` (frontend) passes after all fixes.
- **Not tested yet**: a real scan against Gemini + Supabase, and `npm run eval`. Both need the real keys in `backend/.env`.

## Not finished / what I'd do next
- Fill in `backend/.env`, run a real scan end to end and run `npm run eval`.
- Credit deduction is read-then-write, so two scans at the exact same moment could both pass the check. Fix: a Postgres function that does `UPDATE users SET credits = credits - 1 WHERE id = $1 AND credits > 0 RETURNING credits`, called with `supabase.rpc`.
- Production email is still a stub (logs a warning, sends nothing). Needs nodemailer or a provider like Resend.
- Verification tokens never expire. Needs a `verification_expires_at` column.
- Password reset isn't implemented (pages were removed rather than left broken).
- The submitted code isn't stored, so old scans can't show line highlighting, only the per-finding snippets.
- `multer` and `pg` are in `backend/package.json` but unused.
- `frontend/.env.local` exists in old git history. Check it didn't hold anything sensitive.
- Suggested fixes aren't syntax highlighted (would need a library like Prism).
- The UI has only been checked with `npm run build`, not clicked through in a browser.

## Feature ideas (not built)
- File upload / GitHub repo scanning (multer is already a dependency).
- Export a scan as a PDF or Markdown report.
- "Apply all fixes" to produce a patched version of the file.
- Language dropdown instead of keyword-based detection.
- A GitHub Action that runs FalcoAI on pull requests.
- Track eval scores over time to compare prompt or model changes.

## Explaining the project (interview version)

FalcoAI is a web app that finds security vulnerabilities in code using Google's Gemini model. The frontend is React: a user pastes code on the dashboard and it's sent to an Express API with their JWT. The backend checks the token, validates the code, and takes one credit from the user's balance in Postgres (through Supabase) before calling the AI. It sends Gemini a prompt with the line-numbered code and asks for a strict JSON list of findings. Every response goes through a validator, so a malformed reply fails the scan and refunds the credit instead of crashing or pretending the code is clean. Each finding has a severity, line number, CWE and OWASP category, an explanation, and a fixed version of the vulnerable code. The result is saved as JSON in a `scans` table and sent back to the frontend, which shows a severity summary, highlights the flagged lines, and shows the original and fixed code side by side. Security around the app itself comes from bcrypt-hashed passwords, email verification, JWT auth, rate limits, a strict CORS origin, and request size limits. There's also an evaluation script that runs the scanner on deliberately vulnerable samples and reports how many known issues it caught, so prompt changes can be measured.
