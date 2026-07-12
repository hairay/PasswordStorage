# PasswordStorage

Tkinter GUI for storing encrypted passwords locally with SQLite.

## Run

```powershell
pip install -r requirements.txt
python main.py
```

## Architecture

- `main.py` — tkinter GUI entrypoint. Calls `db.createDB()` on startup.
- `db.py` — SQLite + Fernet encryption layer. All functions use the `@connectionDB` decorator (opens/closes connection automatically).
- `cipher_suite` with hardcoded key is a module-level global in `db.py` (`db.cipher_suite`).
- SQLite file `PasswordsDB` is created in CWD.

## Security notes

- Fernet key is hardcoded in `db.py:4` — **do not commit this to a public repo**.
- Several queries (`loginUser`, `readPasswords`, `deletePassword`, `readNotes`) use f-string interpolation (`'"+user+"'`) — SQL injection risk.

## Gotchas

- No package manager lockfile (`uv` / `pip` freeze). Pin versions with `requirements.txt`.
- No test suite, no CI, no linting config.
- Login auto-creates accounts if they don't exist (see `log_in` logic in `main.py:50`).
- Character limit of 40 enforced on name/password entries via `StringVar.trace`.
- Passwords DB files with different names (`PasswordsDB-AV00287-41929`, `PasswordsDB-HOME_PC`) suggest machine-specific instances — agent should not assume a single DB path.
- Double-click a row to view full notes; Backspace/Delete to remove a password.
