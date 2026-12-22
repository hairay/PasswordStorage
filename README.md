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

```powershell
pip install -r requirements.txt
python server.py
```

Then open <http://127.0.0.1:5000> (defaults to `127.0.0.1:5000`; override with
`python server.py --host <host> --port <port>`). The web version is a plain
HTML/CSS/JS single page served by Flask and shares the same `PasswordsDB`
database, users and encrypted passwords as the desktop app. The first run also
creates the ignored `PasswordsDB.secret` (Flask session secret) next to the
database; losing it only invalidates active web sessions.

> **⚠️ Security warning:** this server is designed for single-user, local use
> and serves **plaintext HTTP** on Werkzeug's development server. Binding
> `--host` to a non-loopback address exposes master passwords and revealed
> passwords on the network unencrypted (no TLS) — not recommended. For remote
> access, put the app behind a reverse proxy with TLS instead.

### Web Features
- Login with the same auto-register flow as the desktop version
- Add / generate / search / edit / delete passwords
- Reveal shows the plaintext for 20 seconds, then masks it again automatically
- Copy Password writes to the clipboard and best-effort clears it after 30 seconds
- Session cookie protected with CSRF header checks and a per-username login
  throttle (5 failures within 5 minutes → temporary lockout)
- Known throttle trade-off: after 5 failed login attempts an account is
  locked for 5 minutes — correct passwords are rejected during the lockout.
  This is intentional anti-brute-force behaviour.

# Preview Images

![alt text](https://github.com/reon150/Password-Storage/blob/master/screenshots/gui.png)

![alt text](https://github.com/reon150/Password-Storage/blob/master/screenshots/notes.png)

