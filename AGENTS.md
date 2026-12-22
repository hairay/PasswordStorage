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

- The Flask app is served at http://127.0.0.1:5000 by default; override with
  `python server.py --host <host> --port <port>`.
- **Security warning:** the web version is designed for single-user, local use
  and serves plaintext HTTP (no TLS) on Werkzeug's development server. Binding
  `--host` to a non-loopback address would expose master passwords and revealed
  passwords on the network unencrypted — not recommended. Put the app behind a
  reverse proxy with TLS for remote access.
- `server.py` owns the Flask app (`create_app()` factory) and the JSON API;
  `templates/` and `static/` hold the plain HTML/CSS/JS frontend (no build
  step, no frameworks).
- The web version shares the same data layer as the desktop app (`db.py`), so
  both versions see the same users and encrypted passwords.
- The Flask session secret comes from (in order): the `create_app(secret_key=...)`
  argument, the `PASSWORD_STORAGE_SECRET_KEY` environment variable, or the
  adjacent auto-generated `PasswordsDB.secret` file.
- Web tests: `python test_server.py`.

## Architecture

- `main.py` owns the GUI and calls the database module for every operation.
- `server.py` owns the web API and calls the same database module; login state
  lives in the Flask session, protected by a CSRF header check
  (`X-Requested-With`) plus Origin/Referer validation and a simple per-username
  login throttle (5 failures in 5 minutes → temporary lockout). Known
  trade-off: during the 5-minute lockout even correct passwords are rejected;
  this is intentional anti-brute-force behaviour.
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
- `PasswordsDB.secret` (the Flask session secret file) is likewise sensitive
  and must never be committed. Losing it only invalidates active web sessions;
  the stored password data is unaffected.
- Login intentionally offers to create a user when the username is absent.
- Name and password StringVars are truncated to 40 characters in the GUI.
- Unit tests are located in `test_db.py` (`python test_db.py`) and
  `test_server.py` (`python test_server.py`); after changes, run the test
  suites and run `python main.py` when GUI verification is possible.
