# Monthwise

Personal finance app: Node + Express + SQLite (better-sqlite3). The frontend is `public/index.html`.

## Run locally
    npm install
    npm start        # http://localhost:3000, database at ./data/monthwise.db

## Deploy to Render
1. Push this folder to GitHub.
2. Render > New > Blueprint (uses render.yaml), or New > Web Service with build `npm install` and start `npm start`.
3. Add a persistent disk mounted at `/var/data` and set env `DB_PATH=/var/data/monthwise.db`.
   Without a disk, Render wipes the SQLite file on every deploy or restart.
4. Optional env: `PUBLIC_URL=https://your-app.onrender.com` (used in reset links).

## Notes
- Passwords use scrypt with a per-user salt. Sessions are a random token in an HttpOnly cookie (only its hash is stored).
- Money is stored as integer paise. The server re-validates every split (must total exactly 100%) and computes allocations itself.
- Forgot password: no mail service is configured, so the reset link is printed in the server log (Render > Logs).
  To email it, add an SMTP or Resend call in `/api/forgot`.
- Back up `monthwise.db` regularly (or use Render disk snapshots).
