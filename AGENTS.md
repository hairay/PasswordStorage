# PasswordStorage

## Run

```powershell
pip install -r requirements.txt
python main.py
```

`main.py` is the Tkinter entrypoint and calls `db.createDB()` before starting
the event loop. Tkinter and SQLite are expected to be available from Python;
only `cryptography` is listed in `requirements.txt`.

## Architecture

- `main.py` owns the GUI and calls the database module for every operation.
- `db.py` owns SQLite access and Fernet encryption. Its `@connectionDB`
  decorator opens, commits, and closes a connection for each database call.
- `db.py` stores the database as `PasswordsDB` next to the module, independent
  of the process current working directory. Keep the adjacent ignored
  `PasswordsDB.key` with it; do not replace existing `PasswordsDB-*` copies
  without checking.

## Important Constraints

- The Fernet key is a module-level hardcoded value in `db.py`; changing it
  makes existing encrypted data unreadable. Treat it as sensitive and do not
  publish or expose it in new output.
- Login intentionally offers to create a user when the username is absent.
- Name and password StringVars are truncated to 40 characters in the GUI.
- There is no test suite, CI, linter, formatter, or typechecker configured;
  after changes, run the application with `python main.py` when GUI
  verification is possible.
