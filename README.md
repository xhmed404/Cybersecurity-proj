# Cybersecurity Project: two defensive tools

Both tools use synthetic or pasted data only.

```
cybersecurity-project/
  README.md
  log-triage/                 Tool 1: Log Triage Tool (single index.html)
  scamcheck/                  Tool 2: ScamCheck message and link checker
    public/index.html         the page (the only folder that gets published)
    functions/api/            server code: check, login, register, logout, me, admin/
    functions/_lib/auth.js    shared login, session, role and logging helpers
    schema.sql                database schema for a NEW database
    upgrade.sql               run once on a database made with the older schema
    wrangler.toml             Cloudflare settings (database id, MAX_USERS)
    .env.example              template for your keys  -> copy to .env
    scripts/                  dev, push-secrets and check-leaks helpers
    package.json              shortcuts: npm run dev / check / secrets / deploy / db:*
```

## Tool 1: Log Triage Tool (`log-triage/`)
Reads a CSV log (time, source_ip, account, event, result) and flags failed logins
followed by a success, unusual logins, and injection strings or high request rates.
Each alert gets a severity and a reason, plus a timeline and a CSV or HTML report.
"Load sample" loads the 02A log sheet. Run it by opening `log-triage/index.html`.

## Tool 2: ScamCheck (`scamcheck/`)
Paste a message or link to get a verdict, reasons and next steps. It has 25 tips
(one at a time), a "Security tip" button, and a Log in button. Logging in turns on
live link checks with VirusTotal and Google Safe Browsing.

### Security controls built in
| Control | How it works here |
|---|---|
| Authentication | Sign up and log in with an **email address** and a strong password. Salted PBKDF2 password hashes; same error for unknown account and wrong password |
| Sessions | Random token (only its hash is stored); cookie is HttpOnly, Secure, SameSite=Strict; 10 minutes idle or 12 hours total, then it ends; logout deletes it |
| Authorisation (roles) | The administrator is created by you with `npm run admin:local` (and `admin:remote`). Everyone who signs up is a `user`, and nobody can sign up as an administrator, not even the first person. The server checks the role on every admin request (401 not logged in, 403 wrong role) |
| User limit | `MAX_USERS` in `wrangler.toml` (default 10), enforced in one atomic database statement |
| Password rules | At least 12 characters with an uppercase letter, a lowercase letter, a number and a symbol; not a common password; must not contain the part of your email before the @. The page shows a live checklist while typing and the server enforces the same rules |
| Rate limiting | 5 failed logins per username (20 per address) then 15 minutes lock; 5 live link checks per user per minute |
| Activity log | Registrations, logins, failures, lockouts, denied access, rate limits, link checks (site name only), removals. Never passwords, tokens, keys or full links. Kept 30 days, shown to admins only |
| Input and output | Parameterised SQL; every value shown on the page is escaped |
| CSRF | SameSite=Strict cookies plus an Origin check on every action that changes data |
| Secrets | API keys are server secrets or in `.env`, never in the page or Git (`npm run check` verifies) |

Not included (listed as limitations): email verification (the page checks the format of an email address but cannot confirm the person owns it), password reset, two-step login (MFA).

Note: the email address is stored in the database column named `username`, so databases created earlier keep working, and older accounts that used a plain username can still log in.

Email addresses are personal data. They appear in the admin activity log, which is kept for 30 days and shown to administrators only.

### Keeping your API keys safe with .env
- Your keys live ONLY in a file named `.env` on your computer. Never in the page or code.
- `.env` is listed in `.gitignore`, so it cannot be uploaded to GitHub by accident.
- `.env` is not inside `public/`, so it is never published.
- Deployed sites do not use `.env`. The keys are uploaded to Cloudflare as encrypted secrets.
- Run `npm run check` any time. It stops with an error if a key appears in a published file.
- If a key ever leaks, delete it in VirusTotal or Google Cloud and create a new one.

### Set up (inside the `scamcheck/` folder)
1. `npx wrangler login`
2. `npx wrangler d1 create scamcheck-db` and paste the `database_id` into `wrangler.toml`
3. Create the tables:
   - on your computer: `npm run db:local`
   - on Cloudflare: `npm run db:remote`
   - **Already made the tables with the older version?** Do NOT run schema.sql again.
     Run `npm run db:upgrade:local` and `npm run db:upgrade:remote` once instead.
     Then create your administrator with `npm run admin:local` and `npm run admin:remote` (see below).
4. Copy `.env.example` to `.env` and fill in `VT_KEY` and `GSB_KEY`.
   Optional: set `INVITE_CODE` so only people with the code can create accounts.
5. Create the administrator. In `.env` set `ADMIN_EMAIL` and `ADMIN_PASSWORD` (the password needs 12+ characters
   with upper and lower case, a number and a symbol), then run:
   - `npm run admin:local`   (your computer)
   - `npm run admin:remote`  (Cloudflare, after the remote database exists)
   The password is hashed on your PC and only the hash reaches the database.
   Afterwards, **delete the `ADMIN_PASSWORD` line from `.env`**. Running the command again resets the
   administrator's password (and signs that account out everywhere).

### Test on your computer
`npm run dev` reads `.env`, starts the site, and removes its temporary file when you stop it.
Open the address it prints. Log in (top right) with your administrator email and password. Anyone else can use **Sign up** to make a normal user account.
To start with a clean database, stop the app, delete the `.wrangler` folder, and run `npm run db:local` again.

### Deploy to Cloudflare Pages
1. `npm run check`   (confirms no key is in a published file)
2. `npm run deploy`
3. `npm run secrets:check`  (lists which names would be uploaded, never the values)
4. `npm run secrets`  (uploads the values from .env as encrypted secrets)
5. `npm run deploy` once more so the secrets take effect.
Also check in the Cloudflare dashboard (your Pages project, Settings, Bindings) that
a D1 database named `DB` points to `scamcheck-db`.
Make sure you ran `npm run admin:remote` so your administrator account exists on the live database.

Limits: a free VirusTotal key allows 4 requests per minute and 500 per day, so only
the first 2 links per check go to VirusTotal.

## Troubleshooting (inside the `scamcheck/` folder)
| Problem | What to do |
|---|---|
| Login says an error, or "The server returned an error" | Run `npm run doctor`. It checks the local database and tells you what is wrong |
| Doctor reports missing tables or columns (an old database) | Stop the app (Ctrl+C), run `npm run reset:local`, then `npm run dev` |
| Doctor reports no administrator | Put `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env`, then run `npm run admin:local` |
| "Incorrect email or password" for the admin | The admin does not exist yet, or the password differs from `.env`. Run `npm run admin:local` again to set it |
| Address already in use | Close the other copy of the app, or restart the PC |

`npm run reset:local` deletes all LOCAL accounts and history, rebuilds the tables and creates the administrator from `.env`.
On your own computer the page now shows the technical detail of a server error, so you can see what failed.
On the live website it only shows a general message.

## Test log (for your report)
| ID | Scenario | Expected | Result |
|---|---|---|---|
| T0 | Sign up on an empty database | Normal user, never an administrator | Pass |
| T1 | Admin opens the admin panel data | 200 with users | Pass |
| T2 | Normal user requests the same data | 403 Forbidden (denied test) | Pass |
| T3 | Live check without logging in | 401 | Pass |
| T4 | Sixth link check within a minute | 429 with wait time | Pass |
| T5 | Five wrong passwords, then the right one | 429 lockout | Pass |
| T6 | Eleventh account | 403, limit reached | Pass |
| T7 | Session idle for 11 minutes | Session ended | Pass |
| T8 | Activity log contents | No passwords, tokens or full links | Pass |
