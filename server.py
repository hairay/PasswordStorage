# ==============================================================================
# 模組名稱：server.py
# 功能描述：密碼管理器的網頁版後端（Flask），與桌面版（main.py）共用 db.py 資料層。
# 核心技術：
#   1. Flask Session（簽章 Cookie）保存登入狀態（HttpOnly + SameSite=Lax）。
#   2. CSRF 防護：/api/* 的寫入方法必須帶 X-Requested-With 標頭，並驗證 Origin/Referer。
#   3. 登入節流：記憶體內 per-username 失敗計數（threading.Lock 保護），
#      5 分鐘內失敗 5 次即暫時鎖定。
# 安全約束：
#   - 任何回應或 log 皆不得包含明文密碼或金鑰內容。
#   - 模組 import 時不得觸碰資料庫；資料庫初始化統一放在 __main__ 區塊。
# ==============================================================================

import argparse
import os
import secrets
import sqlite3
import threading
import time
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken
from flask import Flask, current_app, jsonify, render_template, request, session

import db
from password_generator import generate_strong_password

# 備註欄位長度上限（與前端 maxlength 一致）
NOTES_MAX_LENGTH = 2000
# 強密碼產生長度範圍
GENERATE_MIN_LENGTH = 4
GENERATE_MAX_LENGTH = 128

# 清單上的密碼遮蔽顯示字串（與桌面版 filterPasswords 一致）
MASKED_PASSWORD = "********"
UNAVAILABLE_PASSWORD = "<unavailable>"


# ==============================================================================
# 登入節流器：記憶體內 per-username 失敗計數
# ==============================================================================
class LoginThrottle:
    """簡易登入節流：同一帳號於時間窗內失敗達上限後，一律拒絕其登入嘗試。"""

    WINDOW_SECONDS = 300   # 統計時間窗：5 分鐘
    MAX_FAILURES = 5       # 時間窗內允許的最大失敗次數

    def __init__(self):
        # 以 Lock 保護的 dict：username -> 失敗時間戳清單（time.monotonic）
        self._lock = threading.Lock()
        self._failures = {}

    def is_blocked(self, username):
        """檢查該帳號是否已達失敗上限（順手清理時間窗外的過期紀錄）。"""
        now = time.monotonic()
        with self._lock:
            attempts = self._failures.get(username)
            if not attempts:
                return False
            attempts[:] = [t for t in attempts if now - t < self.WINDOW_SECONDS]
            return len(attempts) >= self.MAX_FAILURES

    def record_failure(self, username):
        """記錄一次登入失敗。"""
        now = time.monotonic()
        with self._lock:
            self._failures.setdefault(username, []).append(now)

    def reset(self, username):
        """登入成功後重置該帳號的失敗計數。"""
        with self._lock:
            self._failures.pop(username, None)


# ==============================================================================
# Secret Key 管理：參數 → 環境變數 → 檔案（自動生成）
# ==============================================================================
def _secret_file_path():
    """secret 檔案與資料庫同目錄（比照 db.py 的擺放方式），命名為 <DB名稱>.secret。"""
    db_path = Path(db.DB_PATH)
    return db_path.with_name(db_path.name + ".secret")


def _load_secret_key(explicit_key=None):
    """
    決定 Flask session 的簽章金鑰，優先順序：
      1. create_app(secret_key=...) 傳入參數
      2. 環境變數 PASSWORD_STORAGE_SECRET_KEY
      3. 既有的 PasswordsDB.secret 檔案
      4. 自動生成並寫入 PasswordsDB.secret（比照 db.py 嘗試 chmod 600）
    注意：secret 內容視為敏感資訊，禁止記錄到任何 log。
    """
    if explicit_key:
        return explicit_key

    configured = os.environ.get("PASSWORD_STORAGE_SECRET_KEY")
    if configured:
        return configured

    secret_path = _secret_file_path()
    if secret_path.exists():
        content = secret_path.read_text(encoding="utf-8").strip()
        if content:
            return content

    # 首次執行：自動生成隨機 secret 並寫入檔案
    value = secrets.token_urlsafe(48)
    secret_path.write_text(value + "\n", encoding="utf-8")
    try:
        # 在 Unix 系統上嘗試限制檔案權限為僅擁有者可讀寫 (600)
        secret_path.chmod(0o600)
    except OSError:
        pass  # Windows 系統可能不支援 chmod 0o600，忽略此例外
    return value


# ==============================================================================
# 共用輔助函式與裝飾器
# ==============================================================================
def login_required(view):
    """裝飾器：要求 Flask session 中已有登入使用者，否則回 401。"""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)
    return wrapper


def db_error_guard(view):
    """裝飾器：將 sqlite3.Error 統一轉為 500 database_error（log 僅記錄例外字串）。"""
    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except sqlite3.Error as exc:
            # 只記錄資料庫例外字串，不包含任何請求內容（避免洩漏明文密碼）
            current_app.logger.error("Database error: %s", exc)
            return jsonify({"error": "database_error"}), 500
    return wrapper


def _json_body():
    """解析 JSON 請求主體；缺失、格式錯誤或非物件（dict）時回傳 None。"""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _has_strings(data, keys):
    """驗證指定欄位皆存在且為字串型別。"""
    return all(isinstance(data.get(key), str) for key in keys)


def _extract_notes(data):
    """
    解析 notes 欄位（可缺省，預設空字串）。
    :return: (notes, None) 或 (None, 錯誤回應)
    """
    notes = data.get("notes", "")
    if notes is None:
        notes = ""
    if not isinstance(notes, str):
        return None, (jsonify({"error": "invalid_request"}), 400)
    if len(notes) > NOTES_MAX_LENGTH:
        return None, (jsonify({"error": "notes_too_long"}), 400)
    return notes, None


def _masked_password(blob):
    """比照桌面版 filterPasswords：解密測試成功回傳遮蔽字串，失敗回傳不可用標記。"""
    try:
        db.decryptPassword(blob)
        return MASKED_PASSWORD
    except (InvalidToken, UnicodeDecodeError, TypeError):
        return UNAVAILABLE_PASSWORD


# ==============================================================================
# App Factory
# ==============================================================================
def create_app(secret_key=None):
    """建立並設定 Flask 應用程式與所有路由（不觸碰資料庫）。"""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.update(
        SECRET_KEY=secret_key or _load_secret_key(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME="password_storage_session",
        MAX_CONTENT_LENGTH=64 * 1024,  # 限制請求主體大小，降低濫用風險
    )

    # 登入節流器（每個 app 實例獨立一份）
    throttle = LoginThrottle()

    # ------------------------------------------------------------------
    # CSRF 防護：/api/* 的寫入方法必須帶 X-Requested-With 標頭（僅同源前端會帶）
    # ------------------------------------------------------------------
    @app.before_request
    def csrf_protect():
        if request.path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE"):
            if request.headers.get("X-Requested-With") != "XMLHttpRequest":
                return jsonify({"error": "csrf_check_failed"}), 403
            # 若帶 Origin/Referer，其 host 必須與本站一致，阻擋跨站偽造來源
            for header_name in ("Origin", "Referer"):
                value = request.headers.get(header_name)
                if value:
                    parts = urlsplit(value)
                    if parts.netloc and parts.netloc != request.host:
                        return jsonify({"error": "csrf_check_failed"}), 403
        return None

    # ------------------------------------------------------------------
    # 安全回應標頭：禁止快取（reveal 端點會回傳明文密碼，決不可被快取）並阻擋 MIME 嗅探
    # ------------------------------------------------------------------
    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # 請求主體過大（超過 MAX_CONTENT_LENGTH）時回 JSON 格式錯誤，維持 API 一致性
    @app.errorhandler(413)
    def payload_too_large(error):
        return jsonify({"error": "payload_too_large"}), 413

    # ------------------------------------------------------------------
    # 頁面路由
    # ------------------------------------------------------------------
    @app.get("/")
    def index():
        return render_template("index.html")

    # ------------------------------------------------------------------
    # 登入狀態 API
    # ------------------------------------------------------------------
    @app.get("/api/session")
    def api_session():
        user = session.get("user")
        return jsonify({"authenticated": user is not None, "username": user})

    @app.post("/api/login")
    @db_error_guard
    def api_login():
        data = _json_body()
        if data is None:
            return jsonify({"error": "invalid_json"}), 400
        if not _has_strings(data, ("username", "password")):
            return jsonify({"error": "invalid_request"}), 400
        username = data["username"]

        # 登入節流：達失敗上限的帳號一律拒絕（即使密碼正確）
        if throttle.is_blocked(username):
            return jsonify({"error": "too_many_attempts"}), 429

        try:
            result = db.loginUser(username, data["password"])
        except ValueError as exc:
            # 沿用 db.py 的 40 字元驗證訊息（英文）
            return jsonify({"error": str(exc)}), 400
        except sqlite3.IntegrityError:
            return jsonify({"error": "integrity_error"}), 409

        if result == "yes":
            throttle.reset(username)
            session["user"] = username
            return jsonify({"ok": True})

        # 密碼錯誤與帳號不存在皆計入失敗次數，避免帳號列舉暴力破解
        throttle.record_failure(username)
        if result == "no":
            return jsonify({"error": "wrong_password"}), 401
        return jsonify({"error": "user_not_found"}), 404

    @app.post("/api/register")
    @db_error_guard
    def api_register():
        data = _json_body()
        if data is None:
            return jsonify({"error": "invalid_json"}), 400
        if not _has_strings(data, ("username", "password")):
            return jsonify({"error": "invalid_request"}), 400
        username = data["username"]

        try:
            db.createUser(username, data["password"])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except sqlite3.IntegrityError:
            return jsonify({"error": "user_exists"}), 409

        # 註冊成功後自動登入（與桌面版行為一致）
        session["user"] = username
        return jsonify({"ok": True}), 201

    @app.post("/api/logout")
    def api_logout():
        session.clear()
        return jsonify({"ok": True})

    # ------------------------------------------------------------------
    # 密碼 CRUD API（全部需登入；db 函式皆以使用者過濾，天然具備擁有者隔離）
    # ------------------------------------------------------------------
    @app.get("/api/passwords")
    @login_required
    @db_error_guard
    def api_list_passwords():
        rows = db.readPasswords(session["user"])
        result = [
            {
                "id": password_id,
                "name": name,
                "password": _masked_password(blob),
                "notes": notes or "",
            }
            for password_id, name, blob, notes in rows
        ]
        return jsonify(result)

    @app.post("/api/passwords")
    @login_required
    @db_error_guard
    def api_create_password():
        data = _json_body()
        if data is None:
            return jsonify({"error": "invalid_json"}), 400
        if not _has_strings(data, ("name", "password")):
            return jsonify({"error": "invalid_request"}), 400
        notes, error = _extract_notes(data)
        if error is not None:
            return error
        try:
            db.insertPasswordData(session["user"], data["name"], data["password"], notes)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True}), 201

    def _ensure_owned(password_id):
        """確認該 id 的密碼屬於目前使用者；不存在時回傳 404 回應（否則回傳 None）。"""
        blob = db.readPassword(session["user"], password_id)
        if blob is None:
            return jsonify({"error": "not_found"}), 404
        return None

    @app.put("/api/passwords/<int:password_id>")
    @login_required
    @db_error_guard
    def api_update_password(password_id):
        data = _json_body()
        if data is None:
            return jsonify({"error": "invalid_json"}), 400
        if not _has_strings(data, ("name", "password")):
            return jsonify({"error": "invalid_request"}), 400
        notes, error = _extract_notes(data)
        if error is not None:
            return error
        # 先確認該 id 屬於目前使用者，避免洩漏其他使用者的條目存在與否
        not_found = _ensure_owned(password_id)
        if not_found is not None:
            return not_found
        try:
            db.updatePassword(session["user"], password_id, data["name"], data["password"], notes)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True})

    @app.delete("/api/passwords/<int:password_id>")
    @login_required
    @db_error_guard
    def api_delete_password(password_id):
        not_found = _ensure_owned(password_id)
        if not_found is not None:
            return not_found
        db.deletePassword(session["user"], password_id)
        return jsonify({"ok": True})

    @app.get("/api/passwords/<int:password_id>/reveal")
    @login_required
    @db_error_guard
    def api_reveal_password(password_id):
        blob = db.readPassword(session["user"], password_id)
        if blob is None:
            return jsonify({"error": "not_found"}), 404
        try:
            plain = db.decryptPassword(blob)
        except (InvalidToken, UnicodeDecodeError, TypeError):
            # 僅記錄事件與 id，不記錄任何密碼內容
            current_app.logger.error("Reveal failed: cannot decrypt password id=%s", password_id)
            return jsonify({"error": "decrypt_failed"}), 500
        return jsonify({"password": plain})

    # ------------------------------------------------------------------
    # 強密碼產生 API（隨機字串無敏感資料，開放給未登入使用者）
    # ------------------------------------------------------------------
    @app.get("/api/generate")
    def api_generate():
        raw_length = request.args.get("length", "16")
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            return jsonify({"error": "invalid_length"}), 400
        if length < GENERATE_MIN_LENGTH or length > GENERATE_MAX_LENGTH:
            return jsonify({"error": "invalid_length"}), 400
        return jsonify({"password": generate_strong_password(length)})

    return app


# ==============================================================================
# 程式進入點（Entry Point）：僅在直接執行本檔時初始化資料庫並啟動伺服器
# ==============================================================================
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Password Storage 網頁版伺服器")
    parser.add_argument("--host", default="127.0.0.1", help="監聽位址（預設 127.0.0.1）")
    parser.add_argument("--port", type=int, default=5000, help="監聽埠（預設 5000）")
    args = parser.parse_args()

    # M-1 安全警告：綁到非 loopback 位址時，以明文 HTTP 對外提供服務，風險極高
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("=" * 74)
        print("WARNING: binding to a non-loopback address!")
        print("This app serves PLAINTEXT HTTP (no TLS) on the Werkzeug development")
        print("server, which is not hardened for production. Master passwords and")
        print("revealed passwords would travel the network unencrypted. If you need")
        print("remote access, put this app behind a reverse proxy with TLS instead.")
        print("=" * 74)

    # 確保資料庫與資料表已建立（import 本模組時不會執行到這裡）
    db.createDB()
    app = create_app()
    app.run(host=args.host, port=args.port)
