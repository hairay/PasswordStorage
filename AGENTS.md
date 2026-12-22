# PasswordStorage

## Run

```powershell
pip install -r requirements.txt
python main.py
```

`main.py` is the Tkinter entrypoint and calls `db.createDB()` before starting
the event loop. Tkinter and SQLite are expected to be available from Python;
`cryptography` and `flask` are listed in `requirements.txt`.

## Web Version

```powershell
pip install -r requirements.txt
python server.py
```

Two usage modes:

- **A. 純本地**：`python server.py` → open http://127.0.0.1:5000 (override with
  `python server.py --host <host> --port <port>`).
- **B. GitHub Pages 前端 + 本地 API**：push the repo, then repo Settings →
  Pages → *Deploy from a branch* → `master`/`main` **+ `/docs` folder** →
  Save. Start the local API with plain `python server.py` — it auto-derives
  the Pages origin `https://<account>.github.io` from the repo's `origin`
  remote at startup (anchor-regex parsing: github.com HTTPS/SSH forms only,
  account `[A-Za-z0-9-]+`; non-GitHub or lookalike hosts are ignored,
  fail-closed). Allow-list merge order: CLI `--cors-origin` (repeatable) +
  env `PASSWORD_STORAGE_ALLOWED_ORIGINS` (comma-separated) + auto-detected
  origin; entries are deduplicated after normalization. A **custom domain**
  (or non-GitHub remote) still requires explicit `--cors-origin`/env.
  Remotes in `ssh://` URL form are not auto-detected (only HTTPS and
  `git@github.com:` SCP forms) — use `--cors-origin` for those.
  The origin is **scheme://host only (no path)** — a `/repo/` subpath is the
  same origin.
- `server.py` owns the Flask app (`create_app(secret_key=None,
  allowed_origins=None)` factory) and the JSON API; `docs/` holds the plain
  HTML/CSS/JS frontend as a **single source** shared by local serving and
  GitHub Pages (no build step, no frameworks; resource references are
  relative paths).
- Auth is a **stateless Bearer token** (HMAC-signed, 24-hour expiry) sent via
  the `Authorization` header — github.io → localhost cross-site calls cannot
  rely on session cookies (SameSite / third-party cookie blocking). The token
  lives in the browser's `localStorage`; logout is client-side deletion and
  there is **no server-side revocation** (known trade-off).
- CSRF remains defended in depth: `/api/*` write methods require the
  `X-Requested-With` header, and Origin/Referer must be same-host **or** an
  origin on the CORS allow-list. CORS headers are only emitted for
  allow-listed origins (never with credentials).
- **Security warning:** the web version is designed for single-user, local use
  and serves plaintext HTTP (no TLS) on Werkzeug's development server. Binding
  `--host` to a non-loopback address would expose master passwords and revealed
  passwords on the network unencrypted — not recommended. Put the app behind a
  reverse proxy with TLS for remote access. Chrome/Edge/Firefox treat
  `127.0.0.1` as trustworthy (HTTPS page → `http://127.0.0.1` is not blocked
  as mixed content); **Safari compatibility is not guaranteed**. The frontend
  CSP restricts `connect-src` to `127.0.0.1`/`localhost` (any port) — if the
  API runs on another host, update the CSP meta in `docs/index.html`.
- The web version shares the same data layer as the desktop app (`db.py`), so
  both versions see the same users and encrypted passwords.
- The app secret comes from (in order): the `create_app(secret_key=...)`
  argument, the `PASSWORD_STORAGE_SECRET_KEY` environment variable, or the
  adjacent auto-generated `PasswordsDB.secret` file (token signing keys are
  derived from it with domain separation). If you set
  `PASSWORD_STORAGE_SECRET_KEY` yourself, use a **long random value** (e.g.
  `python -c "import secrets;print(secrets.token_urlsafe(48))"`); weak values
  reduce the token's forgery resistance.
- CORS allow-list entries are **normalized** on startup (lowercase scheme/host,
  default ports dropped, paths stripped; invalid entries are reported and
  dropped) and the effective list is printed at startup. Matching stays an
  exact-string set comparison — no prefix/substring matching, empty list by
  default (fail-closed).
- Web tests: `python test_server.py`.

## Architecture

- `main.py` owns the GUI and calls the database module for every operation.
- `server.py` owns the web API and calls the same database module. Auth is a
  stateless Bearer token (HMAC-signed, 24h expiry, stored in the frontend's
  `localStorage`), protected by CSRF header checks (`X-Requested-With`) plus
  Origin/Referer validation (same-host or CORS allow-list) and a simple
  per-username login throttle (5 failures in 5 minutes → temporary lockout).
  Known trade-off: during the 5-minute lockout even correct passwords are
  rejected; this is intentional anti-brute-force behaviour.
- `docs/` holds the web frontend as a single source (index.html, style.css,
  app.js, config.js); served locally by Flask and deployable to GitHub Pages
  from the `/docs` folder.
- `password_generator.py` holds `generate_strong_password()`, shared by the
  desktop and web versions.
- `db.py` owns SQLite access and Fernet encryption. Its `@connectionDB`
  decorator opens, commits, and closes a connection for each database call.
- `db.py` stores the database as `PasswordsDB` next to the module, independent
  of the process current working directory. Keep the adjacent ignored
  `PasswordsDB.key` with it; do not replace existing `PasswordsDB-*` copies
  without checking.

## Important Constraints

- The Fernet key is loaded from `PasswordsDB.key` or the `PASSWORD_STORAGE_KEY`
  environment variable; losing or changing it makes existing encrypted data
  unreadable. Treat it as sensitive and do not publish or expose it in new output.
- `PasswordsDB.secret` (the app secret used to derive token signing keys) is
  likewise sensitive and must never be committed. Losing it only invalidates
  previously issued login tokens (users just sign in again); the stored
  password data is unaffected.
- Login intentionally offers to create a user when the username is absent.
- Name and password StringVars are truncated to 40 characters in the GUI.
- Unit tests are located in `test_db.py` (`python test_db.py`) and
  `test_server.py` (`python test_server.py`); after changes, run the test
  suites and run `python main.py` when GUI verification is possible.
