# ==============================================================================
# 模組名稱：server.py
# 功能描述：密碼管理器的網頁版後端（Flask），與桌面版（main.py）共用 db.py 資料層。
#           前端可部署於 GitHub Pages（github.io），由瀏覽器跨站呼叫本機 API。
# 核心技術：
#   1. Bearer Token 認證（無狀態、HMAC 簽章）：github.io 跨站呼叫本地 API 時，
#      SameSite／第三方 cookie 封鎖使 session cookie 不可行；改用 Bearer token，
#      由前端保存並於 Authorization 標頭攜帶，不依賴 cookie。
#   2. CSRF 縱深防禦：/api/* 的寫入方法仍須帶 X-Requested-With 標頭，並驗證
#      Origin/Referer（同 host，或 origin 位於 CORS 允許清單）。
#   3. CORS：預設不放行任何跨源（安全預設）；僅對允許清單內的 origin 回應
#      跨源標頭，並支援 Chrome Private Network Access preflight。
#   4. 登入節流：記憶體內 per-username 失敗計數（threading.Lock 保護），
#      5 分鐘內失敗 5 次即暫時鎖定。
# 安全約束：
#   - 任何回應或 log 皆不得包含明文密碼、金鑰或 token 內容。
#   - 模組 import 時不得觸碰資料庫；資料庫初始化統一放在 __main__ 區塊。
# ==============================================================================

import argparse
import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken
from flask import Flask, current_app, g, jsonify, render_template, request

import db
from password_generator import generate_strong_password

# 備註欄位長度上限（與前端 maxlength 一致）
NOTES_MAX_LENGTH = 2000
# 強密碼產生長度範圍
GENERATE_MIN_LENGTH = 4
GENERATE_MAX_LENGTH = 128
# Bearer token 有效期限（24 小時）
TOKEN_TTL_SECONDS = 24 * 3600
# 派生 token 簽章金鑰時的 domain separation 常數（避免與其他用途共用同一把 key）
_TOKEN_KEY_CONTEXT = b"password-storage/bearer-token/v1"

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
    決定應用程式 secret（Bearer token 簽章金鑰的來源），優先順序：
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
# Bearer Token：無狀態 HMAC 簽章（payload = username|到期 unix 時間|nonce）
# ==============================================================================
def _as_bytes(value):
    """將 secret 統一為 bytes（檔案／環境變數讀入為 str，測試可能傳 bytes）。"""
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8")


def _derive_token_key(secret_key):
    """
    自應用程式 secret 派生 token 簽章金鑰：
    HMAC-SHA256(secret, "password-storage/bearer-token/v1")，含 domain
    separation，與未來其他用途的金鑰互相隔離。
    """
    return hmac.new(_as_bytes(secret_key), _TOKEN_KEY_CONTEXT, hashlib.sha256).digest()


def _issue_token(username, token_key, ttl_seconds=TOKEN_TTL_SECONDS):
    """
    簽發 Bearer token（無狀態，伺服器端不保存任何資料）：
      payload = username|到期 unix 時間|nonce
      token   = base64url(payload) + "." + base64url(HMAC-SHA256(token_key, payload))
    """
    expiry = int(time.time()) + int(ttl_seconds)
    # nonce 確保同一使用者每次登入產生的 token 皆不同
    nonce = secrets.token_hex(16)
    payload = f"{username}|{expiry}|{nonce}".encode("utf-8")
    signature = hmac.new(token_key, payload, hashlib.sha256).digest()
    return (
        base64.urlsafe_b64encode(payload).decode("ascii")
        + "."
        + base64.urlsafe_b64encode(signature).decode("ascii")
    )


def _verify_token(token, token_key):
    """
    驗證 Bearer token：成功回傳 username；任何格式錯誤、簽章不符或已過期
    一律回傳 None（不拋例外，避免洩漏驗證細節）。
    """
    try:
        payload_b64, signature_b64 = token.split(".")
        payload = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
        signature = base64.urlsafe_b64decode(signature_b64.encode("ascii"))
        expected = hmac.new(token_key, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            return None  # 簽章不符（偽造或遭竄改）
        # 從右側切 2 次，允許 username 本身包含 '|'（簽章已保證 payload 完整性）
        username, expiry_text, _nonce = payload.decode("utf-8").rsplit("|", 2)
        if time.time() > int(expiry_text):
            return None  # token 已過期
        return username
    except (ValueError, TypeError, UnicodeDecodeError):
        return None


# ==============================================================================
# 共用輔助函式與裝飾器
# ==============================================================================
def _bearer_token():
    """從 Authorization 標頭取出 Bearer token；無標頭或格式不符回傳 None。"""
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        token = header[len("Bearer "):].strip()
        return token or None
    return None


def _current_user(token_key):
    """驗證請求攜帶的 Bearer token；有效回傳 username，否則回傳 None。"""
    token = _bearer_token()
    if token is None:
        return None
    return _verify_token(token, token_key)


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
def _normalize_origin(value):
    """
    正規化單一 CORS origin 條目（部署容錯，不改變比對語意）：
    - scheme 與 host 轉小寫
    - 去除預設 port（https→443、http→80）
    - 剝除路徑部分（如尾斜線）
    :return: 正規化後的 origin（scheme://host[:port]）；無法解析出 scheme+host
             或含可疑格式（userinfo）時回傳 None
    """
    if not isinstance(value, str):
        return None
    parts = urlsplit(value.strip())
    scheme = parts.scheme.lower()
    host = parts.netloc.lower()
    if not scheme or not host or "@" in host:
        return None  # 無 scheme/host，或 netloc 含 userinfo（可疑格式）
    if scheme == "https" and host.endswith(":443"):
        host = host[: -len(":443")]
    elif scheme == "http" and host.endswith(":80"):
        host = host[: -len(":80")]
    return f"{scheme}://{host}"


# ==============================================================================
# GitHub Pages origin 自動推導：自本倉庫 origin remote 推導使用者的 Pages 網域
# ==============================================================================
def _pages_origins_from_git():
    """
    自本倉庫的 origin remote URL 推導 GitHub Pages origin（https://<account>.github.io）。

    安全考量：
    - 來源為本機 git 設定（與 PasswordsDB／金鑰同一信任層級），放行對象為使用者
      自己帳號的 Pages 網域，屬便利性預設；CLI --cors-origin 與環境變數
      PASSWORD_STORAGE_ALLOWED_ORIGINS 仍可覆蓋補充。
    - remote URL 以「錨定」regex 嚴格解析：host 精確比對（github.com，大小寫
      不敏感）、帳號限 [A-Za-z0-9-]+，防範 github.com.evil.com、
      github.com@evil.com、git@evil.com: 等混淆 host（一律不匹配）。
    - 任何例外（git 不存在／無 origin remote／逾時）或解析失敗一律回傳空清單，
      維持 fail-closed，不拋出。
    - 僅在 __main__ 啟動流程呼叫；import 本模組不會執行 git。
    """
    repo_dir = Path(__file__).resolve().parent  # 與 cwd 無關，一律以本檔所在目錄為準
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_dir), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return []  # git 不存在／無 origin remote／逾時：維持 fail-closed

    remote_url = result.stdout.strip()
    # 形式一：https://github.com/<account>/<repo>[.git][/]
    match = re.match(
        r"^https://github\.com/(?P<account>[A-Za-z0-9-]+)/[^/\s]+?(?:\.git)?/?$",
        remote_url,
        re.IGNORECASE,
    )
    if match is None:
        # 形式二：git@github.com:<account>/<repo>[.git]
        match = re.match(
            r"^git@github\.com:(?P<account>[A-Za-z0-9-]+)/[^/\s]+?(?:\.git)?/?$",
            remote_url,
            re.IGNORECASE,
        )
    if match is None:
        return []  # 非 GitHub remote（如 GitLab）或混淆 host

    origin = _normalize_origin(f"https://{match.group('account').lower()}.github.io")
    return [origin] if origin else []


def create_app(secret_key=None, allowed_origins=None):
    """
    建立並設定 Flask 應用程式與所有路由（不觸碰資料庫）。
    :param secret_key: 應用程式 secret（token 簽章金鑰來源）；None 時走既有載入邏輯
    :param allowed_origins: CORS 允許的跨源 origin 清單（scheme://host[:port]）；
                            None 時讀環境變數 PASSWORD_STORAGE_ALLOWED_ORIGINS，
                            預設為空（不放行任何跨源）
    """
    secret = secret_key or _load_secret_key()
    token_key = _derive_token_key(secret)

    # CORS 允許清單（安全預設：空集合，不放行任何跨源）。
    # 條目經正規化（scheme/host 小寫、去預設 port、剝除路徑）後，
    # 仍以「精確字串集合」比對——不做前綴/子字串比對，維持 fail-closed。
    if allowed_origins is None:
        raw = os.environ.get("PASSWORD_STORAGE_ALLOWED_ORIGINS", "")
        allowed_origins = [item.strip() for item in raw.split(",") if item.strip()]
    normalized_origins = []
    for entry in allowed_origins:
        origin = _normalize_origin(entry)
        if origin is None:
            print(
                f"WARNING: ignoring invalid CORS origin entry: {entry!r} "
                "(expected scheme://host[:port], e.g. https://user.github.io)"
            )
        elif origin not in normalized_origins:
            normalized_origins.append(origin)
    allowed_origins = set(normalized_origins)

    # 前端單一來源於 docs/（本地與 GitHub Pages 共用），靜態檔案直接掛在根路徑
    app = Flask(__name__, template_folder="docs", static_folder="docs", static_url_path="")
    app.config.update(
        SECRET_KEY=secret,
        MAX_CONTENT_LENGTH=64 * 1024,  # 限制請求主體大小，降低濫用風險
    )
    # 保存正規化後的最終白名單，供啟動訊息（__main__）顯示與部署確認
    app.config["CORS_ALLOWED_ORIGINS"] = allowed_origins

    # 登入節流器（每個 app 實例獨立一份）
    throttle = LoginThrottle()

    def _origin_of(value):
        """取出 Origin/Referer 的 origin 部分（scheme://netloc）；無 netloc 回傳 None。"""
        parts = urlsplit(value)
        if not parts.netloc:
            return None
        if parts.scheme:
            return f"{parts.scheme}://{parts.netloc}"
        return parts.netloc

    def login_required(view):
        """
        裝飾器：驗證 Authorization: Bearer <token>；成功將使用者存入 flask.g，
        失敗（無 token、簽章偽造或過期）回 401 unauthorized。
        """
        @wraps(view)
        def wrapper(*args, **kwargs):
            user = _current_user(token_key)
            if not user:
                return jsonify({"error": "unauthorized"}), 401
            g.user = user
            return view(*args, **kwargs)
        return wrapper

    # ------------------------------------------------------------------
    # CSRF 縱深防禦：/api/* 的寫入方法必須帶 X-Requested-With 標頭，並驗證
    # Origin/Referer——通過條件為「同 host」或「origin 在 CORS 允許清單內」
    # （Bearer token 本身無 CSRF 攻擊面，此檢查為縱深防禦）
    # ------------------------------------------------------------------
    @app.before_request
    def csrf_protect():
        if request.path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE"):
            if request.headers.get("X-Requested-With") != "XMLHttpRequest":
                return jsonify({"error": "csrf_check_failed"}), 403
            for header_name in ("Origin", "Referer"):
                value = request.headers.get(header_name)
                if value:
                    parts = urlsplit(value)
                    if parts.netloc and parts.netloc != request.host:
                        if _origin_of(value) not in allowed_origins:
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

    # ------------------------------------------------------------------
    # CORS：僅對允許清單內的 origin 回應跨源標頭（預設不放行任何跨源）。
    # 不加 Access-Control-Allow-Credentials（token 認證不使用 cookie）。
    # ------------------------------------------------------------------
    @app.after_request
    def cors_headers(response):
        origin = request.headers.get("Origin")
        if origin and origin in allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.vary.add("Origin")
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Requested-With, Authorization"
            response.headers["Access-Control-Max-Age"] = "600"
            # Chrome 的 Private Network Access：公開（HTTPS）頁面對本機發送
            # preflight 時，伺服器需明確同意
            if request.method == "OPTIONS":
                response.headers["Access-Control-Allow-Private-Network"] = "true"
        return response

    # 請求主體過大（超過 MAX_CONTENT_LENGTH）時回 JSON 格式錯誤，維持 API 一致性
    @app.errorhandler(413)
    def payload_too_large(error):
        return jsonify({"error": "payload_too_large"}), 413

    # ------------------------------------------------------------------
    # 頁面與靜態資源（docs/ 單一來源；/style.css、/app.js、/config.js 由 static 服務）
    # ------------------------------------------------------------------
    @app.get("/")
    def index():
        return render_template("index.html")

    # ------------------------------------------------------------------
    # 登入狀態 API（Bearer token）
    # ------------------------------------------------------------------
    @app.get("/api/session")
    def api_session():
        user = _current_user(token_key)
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
            return jsonify({
                "ok": True,
                "token": _issue_token(username, token_key),
                "username": username,
            })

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

        # 註冊成功後自動登入（與桌面版行為一致）：簽發 Bearer token
        return jsonify({
            "ok": True,
            "token": _issue_token(username, token_key),
            "username": username,
        }), 201

    # ------------------------------------------------------------------
    # 密碼 CRUD API（全部需登入；db 函式皆以使用者過濾，天然具備擁有者隔離）
    # ------------------------------------------------------------------
    @app.get("/api/passwords")
    @login_required
    @db_error_guard
    def api_list_passwords():
        rows = db.readPasswords(g.user)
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
            db.insertPasswordData(g.user, data["name"], data["password"], notes)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True}), 201

    def _ensure_owned(password_id):
        """確認該 id 的密碼屬於目前使用者；不存在時回傳 404 回應（否則回傳 None）。"""
        blob = db.readPassword(g.user, password_id)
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
            db.updatePassword(g.user, password_id, data["name"], data["password"], notes)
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
        db.deletePassword(g.user, password_id)
        return jsonify({"ok": True})

    @app.get("/api/passwords/<int:password_id>/reveal")
    @login_required
    @db_error_guard
    def api_reveal_password(password_id):
        blob = db.readPassword(g.user, password_id)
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
    parser.add_argument(
        "--cors-origin", action="append", default=None, metavar="ORIGIN",
        help="允許跨源呼叫的 origin（scheme://host[:port]，不含路徑）；"
             "可重複參數，並與環境變數 PASSWORD_STORAGE_ALLOWED_ORIGINS 合併",
    )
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

    # CORS 允許清單：CLI 參數與環境變數（逗號分隔）合併，再自動推導 git remote 的
    # GitHub Pages origin（重複條目由 create_app 的正規化流程去重）
    env_origins = [
        item.strip()
        for item in os.environ.get("PASSWORD_STORAGE_ALLOWED_ORIGINS", "").split(",")
        if item.strip()
    ]
    auto_origins = _pages_origins_from_git()
    if auto_origins:
        # 英文輸出，避免 Windows codepage（cp950）編碼問題
        print(
            "Auto-detected GitHub Pages origin from git remote: "
            + ", ".join(auto_origins)
        )
    merged_origins = list(args.cors_origin or []) + env_origins + auto_origins

    # 確保資料庫與資料表已建立（import 本模組時不會執行到這裡）
    db.createDB()
    app = create_app(allowed_origins=merged_origins or None)

    # 啟動時顯示正規化後的最終 CORS 白名單，方便部署確認
    effective_origins = app.config.get("CORS_ALLOWED_ORIGINS") or set()
    if effective_origins:
        print("CORS allowed origins (normalized): " + ", ".join(sorted(effective_origins)))
    else:
        print("CORS: no cross-origin origins allowed (default, fail-closed)")

    app.run(host=args.host, port=args.port)
