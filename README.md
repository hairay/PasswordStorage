# Password-Storage
A basic GUI that allows you to store your passwords, with a name and a note

# Requirements

- Python 3.x
- tkinter
- sqlite3
- cryptography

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
```

# Preview Images

![alt text](https://github.com/reon150/Password-Storage/blob/master/screenshots/gui.png)

![alt text](https://github.com/reon150/Password-Storage/blob/master/screenshots/notes.png)

