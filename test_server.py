# ==============================================================================
# 模組名稱：test_server.py
# 功能描述：網頁版 Flask 後端（server.py）的自動化單元測試。
# 核心技術：
#   1. Python 內建 unittest 測試框架 + Flask test client。
#   2. 沿用 test_db.py 的隔離手法：patch db.DB_PATH / db.KEY_PATH 導向臨時目錄，
#      避免污染真實資料庫與金鑰檔案。
#   3. 認證採 Bearer token：登入取得 token，後續請求帶 Authorization 標頭。
#   4. 以 create_app(secret_key="test-secret") 建立測試應用程式（不觸碰 secret 檔案）；
#      過期／偽造 token 測試使用 server 的 issuer 函式直接簽發。
# ==============================================================================

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import db
import server
from server import _derive_token_key, _issue_token, _pages_origins_from_git, create_app

# 所有寫入型請求（POST/PUT/DELETE）都必須帶此標頭（CSRF 縱深防禦）
CSRF_HEADERS = {"X-Requested-With": "XMLHttpRequest"}
# 測試用 secret（非真實金鑰，可於測試中明確傳入）
TEST_SECRET = "test-secret"
# 對應的 token 簽章金鑰（供過期／偽造 token 測試簽發用）
TOKEN_KEY = _derive_token_key(TEST_SECRET)


class IsolatedDbTestCase(unittest.TestCase):
    """共用基底：將 db.DB_PATH / db.KEY_PATH 導向臨時目錄，測試間互相隔離"""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.temp_dir.name, "TestPasswordsDB")
        self.key_file = Path(os.path.join(self.temp_dir.name, "TestPasswordsDB.key"))

        self.patcher_db = patch.object(db, "DB_PATH", self.db_file)
        self.patcher_key = patch.object(db, "KEY_PATH", self.key_file)
        self.patcher_db.start()
        self.patcher_key.start()
        db.createDB()

    def tearDown(self):
        self.patcher_db.stop()
        self.patcher_key.stop()
        self.temp_dir.cleanup()


class TestServer(IsolatedDbTestCase):
    """網頁版 API 的測試案例類別（Bearer token 認證）"""

    def setUp(self):
        super().setUp()
        self.app = create_app(secret_key=TEST_SECRET)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    # ------------------------------------------------------------------
    # 共用輔助方法
    # ------------------------------------------------------------------
    def register(self, client, username, password):
        """註冊新使用者（回應含可用 token）。"""
        return client.post(
            "/api/register",
            json={"username": username, "password": password},
            headers=CSRF_HEADERS,
        )

    def login(self, client, username, password):
        """登入。"""
        return client.post(
            "/api/login",
            json={"username": username, "password": password},
            headers=CSRF_HEADERS,
        )

    def auth_headers(self, token):
        """組出 Authorization: Bearer 標頭。"""
        return {"Authorization": f"Bearer {token}"}

    def login_token(self, client, username, password):
        """登入並回傳 token（斷言登入成功）。"""
        response = self.login(client, username, password)
        self.assertEqual(response.status_code, 200)
        return response.get_json()["token"]

    # ------------------------------------------------------------------
    # 註冊 / 登入流程（token 簽發）
    # ------------------------------------------------------------------
    def test_register_and_login_flow(self):
        """註冊 201（含 token）、登入 200（含 token）、錯誤密碼 401、未知使用者 404、重複註冊 409"""
        # 1. 註冊成功：回應含 ok、token 與 username（自動登入）
        response = self.register(self.client, "alice", "Password123!")
        self.assertEqual(response.status_code, 201)
        body = response.get_json()
        self.assertTrue(body["ok"])
        self.assertIsInstance(body["token"], str)
        self.assertTrue(body["token"])
        self.assertEqual(body["username"], "alice")

        # 2. 重複註冊同一帳號 → 409 user_exists
        response = self.register(self.client, "alice", "OtherPass123!")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json(), {"error": "user_exists"})

        # 3. 登入成功 → 200 且含可用 token
        response = self.login(self.client, "alice", "Password123!")
        self.assertEqual(response.status_code, 200)
        login_body = response.get_json()
        self.assertTrue(login_body["ok"])
        self.assertIsInstance(login_body["token"], str)
        self.assertEqual(login_body["username"], "alice")

        # 4. 密碼錯誤 → 401 wrong_password
        response = self.login(self.client, "alice", "WrongPass")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json(), {"error": "wrong_password"})

        # 5. 查無此使用者 → 404 user_not_found
        response = self.login(self.client, "ghost", "Whatever123")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "user_not_found"})

    def test_session_endpoint(self):
        """GET /api/session：無 token → authenticated=False；有效 token → True；偽造 token → False"""
        self.assertEqual(
            self.client.get("/api/session").get_json(),
            {"authenticated": False, "username": None},
        )

        body = self.register(self.client, "alice", "Password123!").get_json()
        response = self.client.get("/api/session", headers=self.auth_headers(body["token"]))
        self.assertEqual(response.get_json(), {"authenticated": True, "username": "alice"})

        # 偽造 token → 一律視為未登入（回 200 但 authenticated=False）
        forged = body["token"][:-2] + ("AA" if body["token"][-2:] != "AA" else "BB")
        response = self.client.get("/api/session", headers=self.auth_headers(forged))
        self.assertEqual(response.get_json(), {"authenticated": False, "username": None})

    def test_authentication_required(self):
        """未登入（無 token）存取 /api/passwords → 401；「登出」後（不再帶 token）→ 401"""
        self.assertEqual(self.client.get("/api/passwords").status_code, 401)

        body = self.register(self.client, "alice", "Password123!").get_json()
        self.assertEqual(
            self.client.get("/api/passwords", headers=self.auth_headers(body["token"])).status_code,
            200,
        )

        # 無狀態 token 的「登出」＝後續請求不帶 token → 401
        self.assertEqual(self.client.get("/api/passwords").status_code, 401)

    def test_token_validation(self):
        """過期 token / 簽章偽造 token / 錯誤金鑰簽發 / 格式錯誤 / 無標頭 → 一律 401"""
        self.register(self.client, "alice", "Password123!")
        token = self.login_token(self.client, "alice", "Password123!")

        # 有效 token → 200
        self.assertEqual(
            self.client.get("/api/passwords", headers=self.auth_headers(token)).status_code,
            200,
        )

        # 過期 token（以 issuer 函式帶 ttl <= 0 產生）→ 401；session 亦視為未登入
        expired = _issue_token("alice", TOKEN_KEY, ttl_seconds=-10)
        self.assertEqual(
            self.client.get("/api/passwords", headers=self.auth_headers(expired)).status_code,
            401,
        )
        self.assertEqual(
            self.client.get("/api/session", headers=self.auth_headers(expired)).get_json(),
            {"authenticated": False, "username": None},
        )

        # 其他 secret 簽發的 token → 401
        other_key_token = _issue_token("alice", _derive_token_key("other-secret"))
        self.assertEqual(
            self.client.get("/api/passwords", headers=self.auth_headers(other_key_token)).status_code,
            401,
        )

        # 格式錯誤的 token → 401
        for bad_token in ("garbage", "a.b", "x.y.z"):
            response = self.client.get(
                "/api/passwords", headers={"Authorization": f"Bearer {bad_token}"}
            )
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.get_json(), {"error": "unauthorized"})

        # Authorization 標頭格式不符（非 Bearer）→ 401
        response = self.client.get(
            "/api/passwords", headers={"Authorization": f"Token {token}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_invalid_json_body(self):
        """請求主體非 JSON 或缺欄位 → 400"""
        response = self.client.post(
            "/api/login", data="not-json", content_type="application/json", headers=CSRF_HEADERS
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "invalid_json"})

        # 缺少 password 欄位 → 400
        response = self.client.post("/api/login", json={"username": "alice"}, headers=CSRF_HEADERS)
        self.assertEqual(response.status_code, 400)

    # ------------------------------------------------------------------
    # 密碼 CRUD 與 reveal（token 認證）
    # ------------------------------------------------------------------
    def test_password_crud_flow(self):
        """新增 → 列表（遮蔽 ******** 且解密可還原）→ 更新 → 刪除"""
        token = self.register(self.client, "alice", "MasterPass123").get_json()["token"]
        headers = self.auth_headers(token)

        # 1. 新增
        response = self.client.post(
            "/api/passwords",
            json={"name": "Google", "password": "secret123", "notes": "Primary email"},
            headers={**headers, **CSRF_HEADERS},
        )
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["ok"])

        # 2. 列表：password 欄一律遮蔽
        listing = self.client.get("/api/passwords", headers=headers).get_json()
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0]["name"], "Google")
        self.assertEqual(listing[0]["password"], "********")
        self.assertEqual(listing[0]["notes"], "Primary email")
        entry_id = listing[0]["id"]

        # 3. 驗證加密資料可解密還原（直接透過 db 層）
        blob = db.readPassword("alice", entry_id)
        self.assertEqual(db.decryptPassword(blob), "secret123")

        # 4. 更新
        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "Google Workspace", "password": "new_secret456", "notes": "Updated note"},
            headers={**headers, **CSRF_HEADERS},
        )
        self.assertEqual(response.status_code, 200)
        listing = self.client.get("/api/passwords", headers=headers).get_json()
        self.assertEqual(listing[0]["name"], "Google Workspace")
        self.assertEqual(listing[0]["notes"], "Updated note")
        self.assertEqual(db.decryptPassword(db.readPassword("alice", entry_id)), "new_secret456")

        # 5. 刪除
        response = self.client.delete(f"/api/passwords/{entry_id}", headers={**headers, **CSRF_HEADERS})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/passwords", headers=headers).get_json(), [])
        # 刪除後所有操作都應回 404
        self.assertEqual(
            self.client.get(f"/api/passwords/{entry_id}/reveal", headers=headers).status_code,
            404,
        )
        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "X", "password": "y", "notes": ""},
            headers={**headers, **CSRF_HEADERS},
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "not_found"})
        response = self.client.delete(f"/api/passwords/{entry_id}", headers={**headers, **CSRF_HEADERS})
        self.assertEqual(response.status_code, 404)

    def test_reveal_endpoint(self):
        """reveal 端點回傳明文密碼；不存在的 id → 404"""
        token = self.register(self.client, "alice", "Password123!").get_json()["token"]
        headers = self.auth_headers(token)
        self.client.post(
            "/api/passwords",
            json={"name": "GitHub", "password": "gh_secret", "notes": "work"},
            headers={**headers, **CSRF_HEADERS},
        )
        entry_id = self.client.get("/api/passwords", headers=headers).get_json()[0]["id"]

        response = self.client.get(f"/api/passwords/{entry_id}/reveal", headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"password": "gh_secret"})

        response = self.client.get("/api/passwords/9999/reveal", headers=headers)
        self.assertEqual(response.status_code, 404)

    def test_user_isolation(self):
        """使用者隔離：B 對 A 的條目 update / delete / reveal → 404"""
        # 使用者 A 建立一筆資料
        token_alice = self.register(self.client, "alice", "Password123!").get_json()["token"]
        self.client.post(
            "/api/passwords",
            json={"name": "Google", "password": "alice_secret", "notes": ""},
            headers={**self.auth_headers(token_alice), **CSRF_HEADERS},
        )
        entry_id = self.client.get(
            "/api/passwords", headers=self.auth_headers(token_alice)
        ).get_json()[0]["id"]

        # 使用者 B（註冊即取得自己的 token）嘗試跨帳號操作 → 一律 404（如同條目不存在）
        token_bob = self.register(self.client, "bob", "Password123!").get_json()["token"]
        headers_bob = self.auth_headers(token_bob)
        self.assertEqual(self.client.get("/api/passwords", headers=headers_bob).get_json(), [])

        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "Hacked", "password": "x", "notes": ""},
            headers={**headers_bob, **CSRF_HEADERS},
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "not_found"})

        response = self.client.delete(f"/api/passwords/{entry_id}", headers={**headers_bob, **CSRF_HEADERS})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            self.client.get(f"/api/passwords/{entry_id}/reveal", headers=headers_bob).status_code,
            404,
        )

        # A 的資料未被破壞（直接以 db 層驗證）
        self.assertEqual(db.decryptPassword(db.readPassword("alice", entry_id)), "alice_secret")

    # ------------------------------------------------------------------
    # CSRF 縱深防禦
    # ------------------------------------------------------------------
    def test_csrf_protection(self):
        """不帶 X-Requested-With 標頭的 POST → 403；跨站 Origin（未允許）→ 403"""
        token = self.register(self.client, "alice", "Password123!").get_json()["token"]
        auth = self.auth_headers(token)

        response = self.client.post(
            "/api/login", json={"username": "alice", "password": "Password123!"}, headers=auth
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

        # 帶了標頭但 Origin 來自其他站點（未列入允許清單，且非同 host）→ 403
        response = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "Password123!"},
            headers={**CSRF_HEADERS, "Origin": "https://evil.example"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

        # 帶正確標頭與同站 Origin → 不因 CSRF 被拒（此例為未知使用者 404）
        response = self.client.post(
            "/api/login",
            json={"username": "ghost", "password": "Whatever123"},
            headers={**CSRF_HEADERS, "Origin": "http://localhost"},
        )
        self.assertEqual(response.status_code, 404)

    def test_csrf_protection_write_methods(self):
        """PUT / DELETE 不帶 X-Requested-With 標頭 → 403"""
        token = self.register(self.client, "alice", "Password123!").get_json()["token"]
        headers = self.auth_headers(token)
        self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": ""},
            headers={**headers, **CSRF_HEADERS},
        )
        entry_id = self.client.get("/api/passwords", headers=headers).get_json()[0]["id"]

        # PUT 不帶標頭 → 403
        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "N", "password": "p", "notes": ""},
            headers=headers,
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

        # DELETE 不帶標頭 → 403
        response = self.client.delete(f"/api/passwords/{entry_id}", headers=headers)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

    # ------------------------------------------------------------------
    # 強密碼產生
    # ------------------------------------------------------------------
    def test_generate_endpoint(self):
        """預設長度 16 且字元類別齊全；length=3 / -1 → 400"""
        response = self.client.get("/api/generate")
        self.assertEqual(response.status_code, 200)
        password = response.get_json()["password"]
        self.assertEqual(len(password), 16)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in password))

        # 指定長度
        self.assertEqual(len(self.client.get("/api/generate?length=8").get_json()["password"]), 8)

        # 無效長度 → 400
        self.assertEqual(self.client.get("/api/generate?length=3").status_code, 400)
        self.assertEqual(self.client.get("/api/generate?length=129").status_code, 400)
        self.assertEqual(self.client.get("/api/generate?length=abc").status_code, 400)
        self.assertEqual(self.client.get("/api/generate?length=-1").status_code, 400)

    # ------------------------------------------------------------------
    # 備註長度限制
    # ------------------------------------------------------------------
    def test_notes_length_limit(self):
        """notes 超過 2000 字 → 400 notes_too_long；恰好 2000 字 → 201"""
        token = self.register(self.client, "alice", "Password123!").get_json()["token"]
        headers = {**self.auth_headers(token), **CSRF_HEADERS}

        response = self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": "x" * 2001},
            headers=headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "notes_too_long"})

        response = self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": "x" * 2000},
            headers=headers,
        )
        self.assertEqual(response.status_code, 201)

    def test_payload_too_large(self):
        """超過 MAX_CONTENT_LENGTH（64KB）的請求主體 → 413 payload_too_large"""
        token = self.register(self.client, "alice", "Password123!").get_json()["token"]
        headers = {**self.auth_headers(token), **CSRF_HEADERS}

        # 編碼後的 JSON 主體超過 64KB
        response = self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": "x" * (64 * 1024)},
            headers=headers,
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json(), {"error": "payload_too_large"})

    # ------------------------------------------------------------------
    # 登入節流
    # ------------------------------------------------------------------
    def test_login_throttle(self):
        """連續 5 次失敗後，第 6 次即使密碼正確 → 429 too_many_attempts"""
        self.register(self.client, "thr", "RightPass123!")

        # 前 5 次密碼錯誤 → 各回 401
        for _ in range(5):
            response = self.login(self.client, "thr", "WrongPass")
            self.assertEqual(response.status_code, 401)

        # 第 6 次：即使密碼正確也應被節流鎖定
        response = self.login(self.client, "thr", "RightPass123!")
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.get_json(), {"error": "too_many_attempts"})

    def test_login_throttle_reset_on_success(self):
        """
        節流重置：成功登入會清零失敗計數。

        鑑別力設計（為何 5+1 次失敗能證明 reset 生效）：
        成功登入前已累積 3 次失敗；若 throttle.reset() 缺失（計數未被清零），
        成功後第 2 次失敗時累計即達 5 次，會提前回 429 使本測試失敗。
        因此「成功後連續失敗 5 次全部回 401」的斷言能證明 reset 確實清零計數；
        第 6 次失敗回 429 則驗證鎖定本身仍正常作用。
        """
        self.register(self.client, "reset_user", "RightPass123!")

        # 1. 失敗 3 次（尚未達 5 次上限，各回 401）
        for _ in range(3):
            self.assertEqual(self.login(self.client, "reset_user", "WrongPass").status_code, 401)

        # 2. 正確密碼登入成功，應重置該帳號的失敗計數（token 認證下註冊不影響後續登入計數）
        self.assertEqual(self.login(self.client, "reset_user", "RightPass123!").status_code, 200)

        # 3. 連續失敗 5 次應全部回 401（計數已清零，每次檢查時累計 < 5）
        for _ in range(5):
            response = self.login(self.client, "reset_user", "WrongPass")
            self.assertEqual(response.status_code, 401)

        # 4. 第 6 次失敗 → 429 too_many_attempts（鎖定仍正常作用）
        response = self.login(self.client, "reset_user", "WrongPass")
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.get_json(), {"error": "too_many_attempts"})

    # ------------------------------------------------------------------
    # 頁面與靜態資源（docs/ 單一來源）
    # ------------------------------------------------------------------
    def test_index_page(self):
        """GET / 應回傳登入頁 HTML（相對路徑引用，無 /static/ 殘留）"""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Password Storage", response.data)
        self.assertIn(b'href="style.css"', response.data)
        self.assertIn(b'src="app.js"', response.data)
        self.assertIn(b'src="config.js"', response.data)
        self.assertNotIn(b"/static/", response.data)

    def test_docs_static_assets(self):
        """/style.css、/app.js、/config.js 直接服務且含 CSP meta（回應明確關閉，避免 ResourceWarning）"""
        index = self.client.get("/")
        self.assertIn(b"Content-Security-Policy", index.data)
        self.assertIn(b"connect-src", index.data)
        for path in ("/style.css", "/app.js", "/config.js"):
            with self.client.get(path) as response:
                self.assertEqual(response.status_code, 200, path)
        with self.client.get("/config.js") as config_response:
            self.assertIn(b"APP_CONFIG", config_response.data)

    # ------------------------------------------------------------------
    # Token 與特殊使用者名稱
    # ------------------------------------------------------------------
    def test_token_roundtrip_username_with_pipe(self):
        """username 含 '|'（如 a|b）的 token round-trip：rsplit 解析應完整保留使用者名稱"""
        body = self.register(self.client, "a|b", "Password123!").get_json()
        self.assertEqual(body["username"], "a|b")

        # 帶 token 存取 /api/session：authenticated True 且 username 完整（含 '|'）
        response = self.client.get("/api/session", headers=self.auth_headers(body["token"]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"authenticated": True, "username": "a|b"})

    # ------------------------------------------------------------------
    # 移除的端點
    # ------------------------------------------------------------------
    def test_logout_endpoint_removed(self):
        """/api/logout 已移除（無狀態 token 由前端刪除）→ 404/405"""
        response = self.client.post("/api/logout", headers=CSRF_HEADERS)
        self.assertIn(response.status_code, (404, 405))


class TestCors(IsolatedDbTestCase):
    """CORS 與跨源 CSRF 的測試案例（獨立 app，allowed_origins 指定）"""

    def setUp(self):
        super().setUp()
        self.app = create_app(secret_key=TEST_SECRET, allowed_origins=["https://user.github.io"])
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_preflight_allowed_origin(self):
        """OPTIONS preflight（允許的 Origin）→ 200 + ACAO + Vary + ACPAN，且無 Credentials"""
        response = self.client.options(
            "/api/login",
            headers={
                "Origin": "https://user.github.io",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, X-Requested-With, Authorization",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], "https://user.github.io")
        self.assertIn("Origin", response.headers["Vary"])
        self.assertEqual(
            response.headers["Access-Control-Allow-Methods"],
            "GET, POST, PUT, DELETE, OPTIONS",
        )
        self.assertIn("Authorization", response.headers["Access-Control-Allow-Headers"])
        self.assertEqual(response.headers["Access-Control-Max-Age"], "600")
        # Chrome Private Network Access：公開頁面 → 本機請求的要求
        self.assertEqual(response.headers["Access-Control-Allow-Private-Network"], "true")
        # token 認證不使用 cookie，不應出現 Credentials 標頭
        self.assertNotIn("Access-Control-Allow-Credentials", response.headers)

    def test_preflight_disallowed_origin(self):
        """OPTIONS preflight（未允許的 Origin）→ 不含 ACAO（Flask 自動 OPTIONS 仍 200）"""
        response = self.client.options(
            "/api/login",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)

    def test_actual_request_allowed_origin(self):
        """帶允許 Origin 的跨源請求：CSRF 通過、功能正常、回應含 ACAO"""
        response = self.client.post(
            "/api/register",
            json={"username": "alice", "password": "Password123!"},
            headers={**CSRF_HEADERS, "Origin": "https://user.github.io"},
        )
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["ok"])
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], "https://user.github.io")

    def test_disallowed_origin_cross_site_write_blocked(self):
        """帶未允許 Origin 的跨源寫入 → CSRF 403，且回應不含 ACAO"""
        response = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "Password123!"},
            headers={**CSRF_HEADERS, "Origin": "https://evil.example"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)

    def test_disallowed_origin_no_acao(self):
        """帶未允許 Origin 的一般請求 → 回應不含 ACAO"""
        response = self.client.get("/api/session", headers={"Origin": "https://evil.example"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)


class TestPagesOriginsFromGit(unittest.TestCase):
    """自 git remote 自動推導 GitHub Pages origin 的測試（mock subprocess，不真的呼叫 git）"""

    def _patch_run(self, stdout):
        """mock subprocess.run 回傳指定 stdout 的 CompletedProcess 行為。"""
        return patch("server.subprocess.run", return_value=MagicMock(stdout=stdout))

    def test_supported_remote_urls(self):
        """支援的 remote URL 形式 → 推導出帳號的 Pages origin（帳號小寫化）"""
        cases = {
            "https://github.com/hairay/PasswordStorage": "https://hairay.github.io",
            "https://github.com/hairay/PasswordStorage.git": "https://hairay.github.io",
            "git@github.com:hairay/PasswordStorage.git": "https://hairay.github.io",
            "https://GITHUB.COM/hairay/x": "https://hairay.github.io",  # host 大小寫不敏感、帳號小寫化
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                with self._patch_run(url + "\n") as mock_run:
                    self.assertEqual(_pages_origins_from_git(), [expected])
            # 呼叫參數驗證：以 -C 指定 server.py 所在目錄（與 cwd 無關）、timeout 5 秒
            args = mock_run.call_args.args[0]
            self.assertEqual(args[0], "git")
            self.assertEqual(args[1], "-C")
            self.assertEqual(Path(args[2]).resolve(), Path(server.__file__).resolve().parent)
            self.assertEqual(args[3:], ["remote", "get-url", "origin"])
            self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 5)
            self.assertTrue(mock_run.call_args.kwargs.get("check"))
            self.assertTrue(mock_run.call_args.kwargs.get("capture_output"))

    def test_unsupported_remote_urls_fail_closed(self):
        """非 GitHub remote、混淆 host、userinfo、ssh:// 形式 → 一律空清單"""
        cases = (
            "https://gitlab.com/hairay/x",
            "https://github.com.evil.com/hairay/x",
            "https://github.com@evil.com/hairay/x",
            "git@evil.com:hairay/x",
            # userinfo（evil.com@github.com）但 host 看似合法——保守拒絕
            "https://evil.com@github.com/hairay/x",
            # host 含第二個 @（github.com@evil.com）——不匹配
            "git@github.com@evil.com:hairay/x",
            # ssh:// URL 形式——不支援自動偵測（僅 HTTPS 與 git@ SCP 形式）
            "ssh://git@github.com/hairay/x",
        )
        for url in cases:
            with self.subTest(url=url):
                with self._patch_run(url):
                    self.assertEqual(_pages_origins_from_git(), [])

    def test_subprocess_failures_fail_closed(self):
        """git 不存在／逾時／非零結束 → 例外被吞掉，回空清單（不拋出）"""
        with patch("server.subprocess.run", side_effect=OSError("git not found")):
            self.assertEqual(_pages_origins_from_git(), [])
        with patch(
            "server.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="git", timeout=5),
        ):
            self.assertEqual(_pages_origins_from_git(), [])
        with patch(
            "server.subprocess.run",
            side_effect=subprocess.CalledProcessError(returncode=128, cmd="git"),
        ):
            self.assertEqual(_pages_origins_from_git(), [])


if __name__ == "__main__":
    # 執行所有以 test_ 開頭的測試方法
    unittest.main()
