# ==============================================================================
# 模組名稱：db.py
# 功能描述：提供密碼管理器的底層資料庫（SQLite）存取與安全加密／雜湊功能。
# 核心技術：
#   1. Fernet 對稱加密：用於儲存每筆第三方網站／服務的密碼資料。
#   2. PBKDF2-HMAC-SHA256 雜湊：用於保護本系統使用者的「登入主密碼」，防止彩虹表與暴力破解。
#   3. Python 裝飾器 (@connectionDB)：自動化管理資料庫連線、交易（Transaction）與例外回滾。
# ==============================================================================

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

# 定義資料庫檔案與金鑰檔案路徑（與本程式檔位於同一目錄下）
DB_PATH = Path(__file__).resolve().with_name("PasswordsDB")
KEY_PATH = DB_PATH.with_name(DB_PATH.name + ".key")

# PBKDF2 密碼雜湊迭代次數（符合 OWASP 推薦的 600,000 次，增加暴力破解成本）
PBKDF2_ITERATIONS = 600_000


def _load_key():
    """
    載入或自動生成 Fernet 加密金鑰。
    優先順序：
      1. 環境變數 `PASSWORD_STORAGE_KEY`（適合生產環境或指定配置）
      2. 本地金鑰檔案 `PasswordsDB.key`
      3. 若皆不存在，則自動生成一組全新金鑰並寫入檔案
    """
    # 1. 檢查是否設定了環境變數
    configured_key = os.environ.get("PASSWORD_STORAGE_KEY")
    if configured_key:
        key = configured_key.encode("ascii")
    # 2. 檢查本地金鑰檔案是否存在
    elif KEY_PATH.exists():
        key = KEY_PATH.read_bytes().strip()
    # 3. 首次執行：自動生成全新金鑰
    else:
        key = Fernet.generate_key()
        KEY_PATH.write_bytes(key + b"\n")
        try:
            # 在 Unix 系統上嘗試限制金鑰檔案權限為僅擁有者可讀寫 (600)
            KEY_PATH.chmod(0o600)
        except OSError:
            pass  # Windows 系統可能不支援 chmod 0o600，忽略此例外

    # 驗證金鑰格式是否符合 Fernet 要求
    try:
        Fernet(key)
    except (TypeError, ValueError):
        raise RuntimeError("Invalid PASSWORD_STORAGE_KEY or PasswordsDB.key")
    return key


# 初始化全域 Fernet 加密套件實例
cipher_suite = Fernet(_load_key())


def connectionDB(func):
    """
    裝飾器 (Decorator)：自動管理資料庫連線的生命週期與交易（Transaction）。
    - 呼叫前：建立連線並開啟交易 (BEGIN)。
    - 執行成功：自動提交變更 (COMMIT)。
    - 發生例外：自動回滾 (ROLLBACK)，確保資料庫狀態一致性。
    - 結束時：保證關閉連線 (CLOSE)。
    """
    @wraps(func)
    def wrapper(*args, **kwargs):
        connection = sqlite3.connect(DB_PATH)
        try:
            connection.execute("BEGIN")  # 開始交易
            # 將 cursor 傳遞給被裝飾的資料庫操作函式
            result = func(connection.cursor(), *args, **kwargs)
            connection.commit()  # 提交交易
            return result
        except Exception:
            connection.rollback()  # 發生錯誤時回滾所有變更
            raise
        finally:
            connection.close()  # 無論成功或失敗，必定關閉資料庫連線

    return wrapper


def _validate_text(value, field):
    """
    輔助函式：驗證輸入文字是否合法（不可為空、不可全為空白、長度上限 40 字元）。
    :param value: 要驗證的文字內容
    :param field: 欄位名稱（用於錯誤提示訊息）
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} cannot be empty")
    if len(value) > 40:
        raise ValueError(f"{field} cannot exceed 40 characters")


def _hash_password(password):
    """
    將使用者主密碼轉換為安全雜湊值（PBKDF2-HMAC-SHA256）。
    包含 16 位元組隨機 Salt，格式為：pbkdf2_sha256$迭代次數$Salt(Base64)$Digest(Base64)
    """
    # 產生密碼學安全的 16 位元組隨機 Salt（鹽值）
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    # 將演算法名稱、迭代次數、Salt 與 Digest 用 '$' 連接儲存
    return "$".join((
        "pbkdf2_sha256",
        str(PBKDF2_ITERATIONS),
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )).encode("ascii")


def _verify_password(stored_password, password):
    """
    驗證使用者輸入的密碼是否與資料庫中儲存的密碼雜湊相符。
    :return: (is_matched: bool, is_legacy: bool)
             - is_matched: 密碼是否正確
             - is_legacy: 是否為舊版格式（若為 True，需升級為 PBKDF2 雜湊）
    """
    if isinstance(stored_password, str):
        stored_password = stored_password.encode("utf-8")

    # 1. 現代 PBKDF2 格式驗證
    if stored_password.startswith(b"pbkdf2_sha256$"):
        try:
            _, iterations, encoded_salt, encoded_digest = stored_password.decode("ascii").split("$")
            salt = base64.urlsafe_b64decode(encoded_salt.encode("ascii"))
            expected = base64.urlsafe_b64decode(encoded_digest.encode("ascii"))
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(iterations)
            )
            # 使用 compare_digest 防範時序攻擊 (Timing Attack)
            return hmac.compare_digest(actual, expected), False
        except (ValueError, TypeError):
            return False, False

    # 2. 舊版格式相容（舊版本可能是 Fernet 加密儲存，登入成功後需升級）
    try:
        decrypted = cipher_suite.decrypt(stored_password).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, TypeError):
        return False, False
    return hmac.compare_digest(decrypted, password), True


def _encrypt_password(password):
    """使用 Fernet 對稱金鑰將密碼字串加密為 BLOB 二進位資料"""
    return cipher_suite.encrypt(password.encode("utf-8"))


@connectionDB
def createDB(cursor):
    """
    初始化資料庫表格架構，並支援舊資料表架構自動遷移。
    - USERS 表格：儲存使用者帳號與 PBKDF2 密碼雜湊。
    - PASSWORDS_DATA 表格：儲存各項服務的密碼記錄（包含自增 ID、使用者、名稱、加密密碼、備註）。
    """
    # 建立使用者資料表
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS USERS (
            USER TEXT PRIMARY KEY,
            PASSWORD BLOB NOT NULL
        )
    """)

    # 檢查 PASSWORDS_DATA 資料表是否存在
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

    # 若資料表已存在，檢查是否缺少 ID 欄位（舊版相容性遷移）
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
    """
    驗證使用者登入帳號與密碼。
    :return: "yes" (驗證成功), "no" (密碼錯誤), "error" (使用者不存在)
    """
    _validate_text(user, "Username")
    _validate_text(password, "Password")
    cursor.execute("SELECT PASSWORD FROM USERS WHERE USER=?", (user,))
    row = cursor.fetchone()
    if row is None:
        return "error"  # 查無此帳號

    matches, legacy = _verify_password(row[0], password)
    # 若登入成功且為舊版密碼儲存格式，自動將其無感升級為 PBKDF2 安全雜湊
    if matches and legacy:
        cursor.execute("UPDATE USERS SET PASSWORD=? WHERE USER=?", (_hash_password(password), user))
    return "yes" if matches else "no"


@connectionDB
def createUser(cursor, user, password):
    """建立新使用者帳號並儲存雜湊後的密碼"""
    _validate_text(user, "Username")
    _validate_text(password, "Password")
    cursor.execute("INSERT INTO USERS VALUES(?,?)", (user, _hash_password(password)))


@connectionDB
def insertPasswordData(cursor, user, name, password, notes):
    """
    新增一筆密碼記錄到 PASSWORDS_DATA 資料表。
    :param user: 擁有該密碼的使用者帳號
    :param name: 服務／網站名稱（例如 "Google", "GitHub"）
    :param password: 該服務的密碼（會經過 Fernet 加密後儲存）
    :param notes: 額外備註資訊
    """
    _validate_text(user, "Username")
    _validate_text(name, "Name")
    _validate_text(password, "Password")
    cursor.execute(
        "INSERT INTO PASSWORDS_DATA (USER, NAME, PASSWORD, NOTES) VALUES(?,?,?,?)",
        (user, name, _encrypt_password(password), notes or ""),
    )


@connectionDB
def readPasswords(cursor, user):
    """
    查詢指定使用者的所有密碼記錄列表。
    :return: 包含 (ID, NAME, PASSWORD_BLOB, NOTES) 的 tuple 列表
    """
    cursor.execute(
        "SELECT ID, NAME, PASSWORD, NOTES FROM PASSWORDS_DATA WHERE USER=? ORDER BY ID",
        (user,),
    )
    return cursor.fetchall()


@connectionDB
def readPassword(cursor, user, password_id):
    """根據使用者與密碼 ID 讀取單筆加密密碼資料 (BLOB)"""
    cursor.execute(
        "SELECT PASSWORD FROM PASSWORDS_DATA WHERE USER=? AND ID=?",
        (user, password_id),
    )
    row = cursor.fetchone()
    return row[0] if row else None


@connectionDB
def deletePassword(cursor, user, password_id):
    """根據使用者與密碼 ID 刪除指定的密碼記錄"""
    cursor.execute("DELETE FROM PASSWORDS_DATA WHERE USER=? AND ID=?", (user, password_id))


@connectionDB
def readNotes(cursor, user, password_id):
    """根據使用者與密碼 ID 讀取指定的備註內容"""
    cursor.execute("SELECT NOTES FROM PASSWORDS_DATA WHERE USER=? AND ID=?", (user, password_id))
    return cursor.fetchall()


@connectionDB
def updatePassword(cursor, user, password_id, new_name, new_password, new_notes):
    """更新既有密碼記錄的名稱、加密密碼與備註"""
    _validate_text(new_name, "Name")
    _validate_text(new_password, "Password")
    cursor.execute(
        """UPDATE PASSWORDS_DATA
           SET NAME=?, PASSWORD=?, NOTES=?
           WHERE USER=? AND ID=?""",
        (new_name, _encrypt_password(new_password), new_notes or "", user, password_id),
    )


def decryptPassword(value):
    """
    解密密碼字串（將資料庫中的 Fernet 二進位 BLOB 解密還原為明文字串）。
    """
    return cipher_suite.decrypt(value).decode("utf-8")

