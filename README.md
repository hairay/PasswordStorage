# Password-Storage
A basic GUI that allows you to store your passwords, with a name and a note

# Requirements

- Python 3.x
- tkinter
- sqlite3
- cryptography
- flask (for the web version)

# Instructions for using
If you have not created an account yet, try logging in with the account you want and if it is not already in use it will allow you to create it

The first run creates `PasswordsDB` next to `db.py` and the adjacent ignored `PasswordsDB.key`.
Keep both files together and back them up separately; losing the key makes the
encrypted passwords unrecoverable. To use a key from an existing deployment,
set the `PASSWORD_STORAGE_KEY` environment variable before starting the app.

To delete one password, just selected and press backspace or delete from your keyboard

To see the complete notes of a password, double click on the corresponding password

### Features & Shortcuts
- **⚡ Generate Password**: Click `Generate` in the add or edit form to generate a secure random password.
- **🔍 Real-time Search**: Type in the search box to filter saved passwords by name or notes instantly.
- **📋 Copy to Clipboard**: Select a row and click `Copy Password` / `Copy Name`, or right-click to open the context menu.
- **✏️ Edit / 🗑️ Delete**: Edit existing entries or delete using the toolbar buttons, right-click menu, or `Delete`/`Backspace` keys.

## Running Tests

```powershell
python test_db.py
python test_server.py
```

## Web Version

```
瀏覽器 ──HTTPS──> <user>.github.io/<repo>/   （前端：GitHub Pages，由 docs/ 發佈）
   └──HTTP──> http://127.0.0.1:5000           （本地 Flask API）
                    └──> 本地 PasswordsDB（與桌面版共用）
```

Two usage modes:

**A. 純本地（localhost）**

```powershell
pip install -r requirements.txt
python server.py
```

Then open <http://127.0.0.1:5000> (defaults to `127.0.0.1:5000`; override with
`python server.py --host <host> --port <port>`). The web version is a plain
HTML/CSS/JS single page served by Flask from `docs/` (single source shared
with GitHub Pages) and shares the same `PasswordsDB` database, users and
encrypted passwords as the desktop app. The first run also creates the ignored
`PasswordsDB.secret` (signing secret for the login token) next to the
database; losing it only invalidates issued tokens.

**B. GitHub Pages 前端 + 本地 API**

1. Push this repo to GitHub (the frontend lives in `docs/`).
2. Repo **Settings → Pages** → *Deploy from a branch* → pick `master` (or
   `main`) **+ `/docs` folder** → **Save** → wait for the build to finish.
3. Start the local API:

   ```powershell
   python server.py
   ```

   The server automatically derives your GitHub Pages origin
   (`https://<your-account>.github.io`) from the repo's `origin` remote at
   startup (printed as `Auto-detected GitHub Pages origin from git remote:
   ...`); no extra flags needed for the standard `<account>.github.io` setup.
   For a **custom domain** or any other origin, still add `--cors-origin`
   (repeatable) or the `PASSWORD_STORAGE_ALLOWED_ORIGINS` environment
   variable (comma-separated) — explicit entries are merged with the
   auto-detected one. The origin is **scheme://host only (no path)** —
   serving from a `/repo/` subpath is still the same origin. If the git
   remote cannot be detected or is not a github.com URL, **no cross-origin
   access is allowed** (fail-closed); you must whitelist explicitly.
   Entries are normalized on startup (lowercase scheme/host, default ports
   dropped, paths stripped; the final allow-list is printed at startup).
   Remotes in **`ssh://` URL form** are not auto-detected (only the HTTPS
   and `git@github.com:` SCP forms are) — use `--cors-origin` for such
   setups. Also, if you cloned someone else's repo, the auto-detected origin
   belongs to the **upstream owner's** github.io domain (it only affects the
   CSRF defense-in-depth check; the API still requires a login token) —
   override with an explicit `--cors-origin` if unsure.

Then open `https://<your-account>.github.io/<repo>/`. The page loads the
frontend over HTTPS and calls the local Flask API at `http://127.0.0.1:5000`.
Chrome/Edge/Firefox treat `127.0.0.1` as a trustworthy origin, so an HTTPS
page calling `http://127.0.0.1` is **not** blocked as mixed content —
**Safari compatibility is not guaranteed**. The frontend CSP restricts
`connect-src` to `127.0.0.1`/`localhost` (any port); if you run the API on a
different host, update the CSP meta in `docs/index.html` accordingly.

### Web security notes
- Login returns a **Bearer token** (stateless HMAC signature, expires after
  **24 hours**). It is stored in the browser's `localStorage`; logging out
  deletes it locally. There is **no server-side revocation** — a known
  trade-off of stateless tokens. If you set `PASSWORD_STORAGE_SECRET_KEY`
  yourself, use a **long random value** (e.g.
  `python -c "import secrets;print(secrets.token_urlsafe(48))"`); weak values
  reduce the token's forgery resistance.
- CSRF is still defended in depth (`X-Requested-With` header + Origin/Referer
  checks), and CORS is disabled by default (explicit allow-list required).
- Per-username login throttle: 5 failures within 5 minutes → temporary
  lockout. Known trade-off: during the lockout even correct passwords are
  rejected. This is intentional anti-brute-force behaviour.
- > **⚠️ Security warning:** this server is designed for single-user, local
  > use and serves **plaintext HTTP** on Werkzeug's development server.
  > Binding `--host` to a non-loopback address exposes master passwords and
  > revealed passwords on the network unencrypted (no TLS) — not recommended.
  > For remote access, put the app behind a reverse proxy with TLS instead.

### Web Features
- Login with the same auto-register flow as the desktop version
- Add / generate / search / edit / delete passwords
- Reveal shows the plaintext for 20 seconds, then masks it again automatically
- Copy Password writes to the clipboard and best-effort clears it after 30
  seconds (only when the clipboard content is unchanged)

# Preview Images

![alt text](https://github.com/reon150/Password-Storage/blob/master/screenshots/gui.png)

![alt text](https://github.com/reon150/Password-Storage/blob/master/screenshots/notes.png)

