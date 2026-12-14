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
