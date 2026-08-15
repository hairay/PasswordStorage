import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


DB_PATH = Path(__file__).resolve().with_name("PasswordsDB")
KEY_PATH = DB_PATH.with_name(DB_PATH.name + ".key")
PBKDF2_ITERATIONS = 600_000


def _load_key():
    configured_key = os.environ.get("PASSWORD_STORAGE_KEY")
    if configured_key:
        key = configured_key.encode("ascii")
    elif KEY_PATH.exists():
        key = KEY_PATH.read_bytes().strip()
    else:
        key = Fernet.generate_key()
        KEY_PATH.write_bytes(key + b"\n")
        try:
            KEY_PATH.chmod(0o600)
        except OSError:
            pass

    try:
        Fernet(key)
    except (TypeError, ValueError):
        raise RuntimeError("Invalid PASSWORD_STORAGE_KEY or PasswordsDB.key")
    return key


cipher_suite = Fernet(_load_key())


def connectionDB(func):
    """Open one connection per operation and always commit or roll back."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        connection = sqlite3.connect(DB_PATH)
        try:
            connection.execute("BEGIN")
            result = func(connection.cursor(), *args, **kwargs)
            connection.commit()
            return result
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    return wrapper


def _validate_text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} cannot be empty")
    if len(value) > 40:
        raise ValueError(f"{field} cannot exceed 40 characters")


def _hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "$".join((
        "pbkdf2_sha256",
        str(PBKDF2_ITERATIONS),
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )).encode("ascii")


def _verify_password(stored_password, password):
    if isinstance(stored_password, str):
        stored_password = stored_password.encode("utf-8")

    if stored_password.startswith(b"pbkdf2_sha256$"):
        try:
            _, iterations, encoded_salt, encoded_digest = stored_password.decode("ascii").split("$")
            salt = base64.urlsafe_b64decode(encoded_salt.encode("ascii"))
            expected = base64.urlsafe_b64decode(encoded_digest.encode("ascii"))
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(iterations)
            )
            return hmac.compare_digest(actual, expected), False
        except (ValueError, TypeError):
            return False, False

    try:
        decrypted = cipher_suite.decrypt(stored_password).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, TypeError):
        return False, False
    return hmac.compare_digest(decrypted, password), True


def _encrypt_password(password):
    return cipher_suite.encrypt(password.encode("utf-8"))


@connectionDB
def createDB(cursor):
    """Create the schema and migrate old password rows to stable IDs."""
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS USERS (
            USER TEXT PRIMARY KEY,
            PASSWORD BLOB NOT NULL
        )
    """)
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='PASSWORDS_DATA'")
    if cursor.fetchone() is None:
        cursor.execute("""
            CREATE TABLE PASSWORDS_DATA (
                ID INTEGER PRIMARY KEY AUTOINCREMENT,
                USER TEXT NOT NULL,
                NAME TEXT NOT NULL,
                PASSWORD BLOB NOT NULL,
                NOTES TEXT NOT NULL DEFAULT ''
            )
        """)
        return

    columns = {row[1] for row in cursor.execute("PRAGMA table_info(PASSWORDS_DATA)")}
    if "ID" not in columns:
        cursor.execute("DROP TABLE IF EXISTS PASSWORDS_DATA_NEW")
        cursor.execute("""
            CREATE TABLE PASSWORDS_DATA_NEW (
                ID INTEGER PRIMARY KEY AUTOINCREMENT,
                USER TEXT NOT NULL,
                NAME TEXT NOT NULL,
                PASSWORD BLOB NOT NULL,
                NOTES TEXT NOT NULL DEFAULT ''
            )
        """)
        cursor.execute("""
            INSERT INTO PASSWORDS_DATA_NEW (USER, NAME, PASSWORD, NOTES)
            SELECT USER, NAME, PASSWORD, COALESCE(NOTES, '') FROM PASSWORDS_DATA
        """)
        cursor.execute("DROP TABLE PASSWORDS_DATA")
        cursor.execute("ALTER TABLE PASSWORDS_DATA_NEW RENAME TO PASSWORDS_DATA")


@connectionDB
def loginUser(cursor, user, password):
    _validate_text(user, "Username")
    _validate_text(password, "Password")
    cursor.execute("SELECT PASSWORD FROM USERS WHERE USER=?", (user,))
    row = cursor.fetchone()
    if row is None:
        return "error"

    matches, legacy = _verify_password(row[0], password)
    if matches and legacy:
        cursor.execute("UPDATE USERS SET PASSWORD=? WHERE USER=?", (_hash_password(password), user))
    return "yes" if matches else "no"


@connectionDB
def createUser(cursor, user, password):
    _validate_text(user, "Username")
    _validate_text(password, "Password")
    cursor.execute("INSERT INTO USERS VALUES(?,?)", (user, _hash_password(password)))


@connectionDB
def insertPasswordData(cursor, user, name, password, notes):
    _validate_text(user, "Username")
    _validate_text(name, "Name")
    _validate_text(password, "Password")
    cursor.execute(
        "INSERT INTO PASSWORDS_DATA (USER, NAME, PASSWORD, NOTES) VALUES(?,?,?,?)",
        (user, name, _encrypt_password(password), notes or ""),
    )


@connectionDB
def readPasswords(cursor, user):
    cursor.execute(
        "SELECT ID, NAME, PASSWORD, NOTES FROM PASSWORDS_DATA WHERE USER=? ORDER BY ID",
        (user,),
    )
    return cursor.fetchall()


@connectionDB
def readPassword(cursor, user, password_id):
    cursor.execute(
        "SELECT PASSWORD FROM PASSWORDS_DATA WHERE USER=? AND ID=?",
        (user, password_id),
    )
    row = cursor.fetchone()
    return row[0] if row else None


@connectionDB
def deletePassword(cursor, user, password_id):
    cursor.execute("DELETE FROM PASSWORDS_DATA WHERE USER=? AND ID=?", (user, password_id))


@connectionDB
def readNotes(cursor, user, password_id):
    cursor.execute("SELECT NOTES FROM PASSWORDS_DATA WHERE USER=? AND ID=?", (user, password_id))
    return cursor.fetchall()


@connectionDB
def updatePassword(cursor, user, password_id, new_name, new_password, new_notes):
    _validate_text(new_name, "Name")
    _validate_text(new_password, "Password")
    cursor.execute(
        """UPDATE PASSWORDS_DATA
           SET NAME=?, PASSWORD=?, NOTES=?
           WHERE USER=? AND ID=?""",
        (new_name, _encrypt_password(new_password), new_notes or "", user, password_id),
    )


def decryptPassword(value):
    return cipher_suite.decrypt(value).decode("utf-8")
