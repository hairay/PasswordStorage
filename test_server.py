# ==============================================================================
# 模組名稱：test_server.py
# 功能描述：網頁版 Flask 後端（server.py）的自動化單元測試。
# 核心技術：
#   1. Python 內建 unittest 測試框架 + Flask test client。
#   2. 沿用 test_db.py 的隔離手法：patch db.DB_PATH / db.KEY_PATH 導向臨時目錄，
#      避免污染真實資料庫與金鑰檔案。
#   3. 以 create_app(secret_key="test-secret") 建立測試用應用程式（不觸碰 secret 檔案）。
# ==============================================================================

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import db
from server import create_app

# 所有寫入型請求（POST/PUT/DELETE）都必須帶此標頭（CSRF 防護）
CSRF_HEADERS = {"X-Requested-With": "XMLHttpRequest"}


class TestServer(unittest.TestCase):
    """網頁版 API 的測試案例類別"""

    def setUp(self):
        """每個測試前建立隔離的臨時資料庫與全新的 Flask 測試應用程式。"""
        # 1. 建立臨時資料夾，並將 db 路徑導向該處
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.temp_dir.name, "TestPasswordsDB")
        self.key_file = Path(os.path.join(self.temp_dir.name, "TestPasswordsDB.key"))

        self.patcher_db = patch.object(db, "DB_PATH", self.db_file)
        self.patcher_key = patch.object(db, "KEY_PATH", self.key_file)
        self.patcher_db.start()
        self.patcher_key.start()

        # 2. 建立資料表架構
        db.createDB()

        # 3. 建立測試用 Flask 應用程式與 test client
        self.app = create_app(secret_key="test-secret")
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        """清理 patch 與臨時資料夾。"""
        self.patcher_db.stop()
        self.patcher_key.stop()
        self.temp_dir.cleanup()

    # ------------------------------------------------------------------
    # 共用輔助方法
    # ------------------------------------------------------------------
    def register(self, client, username, password):
        """註冊新使用者（自動登入）。"""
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

    def logout(self, client):
        """登出。"""
        return client.post("/api/logout", headers=CSRF_HEADERS)

    # ------------------------------------------------------------------
    # 註冊 / 登入流程
    # ------------------------------------------------------------------
    def test_register_and_login_flow(self):
        """註冊 201、登入 200、錯誤密碼 401、未知使用者 404、重複註冊 409"""
        # 1. 註冊成功並自動登入
        response = self.register(self.client, "alice", "Password123!")
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["ok"])

        # 2. 重複註冊同一帳號 → 409 user_exists
        response = self.register(self.client, "alice", "OtherPass123!")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json(), {"error": "user_exists"})

        # 3. 登出後重新登入
        self.assertEqual(self.logout(self.client).status_code, 200)
        response = self.login(self.client, "alice", "Password123!")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["ok"])

        # 4. 密碼錯誤 → 401 wrong_password
        self.logout(self.client)
        response = self.login(self.client, "alice", "WrongPass")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json(), {"error": "wrong_password"})

        # 5. 查無此使用者 → 404 user_not_found
        response = self.login(self.client, "ghost", "Whatever123")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "user_not_found"})

    def test_session_endpoint(self):
        """GET /api/session：未登入時 authenticated=False，登入後回傳使用者名稱"""
        response = self.client.get("/api/session")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"authenticated": False, "username": None})

        self.register(self.client, "alice", "Password123!")
        response = self.client.get("/api/session")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"authenticated": True, "username": "alice"})

    def test_authentication_required(self):
        """未登入存取 /api/passwords → 401；登出後再存取 → 401"""
        self.assertEqual(self.client.get("/api/passwords").status_code, 401)

        self.register(self.client, "alice", "Password123!")
        self.assertEqual(self.client.get("/api/passwords").status_code, 200)

        self.logout(self.client)
        self.assertEqual(self.client.get("/api/passwords").status_code, 401)

    def test_write_and_reveal_require_auth(self):
        """登出後對 reveal / PUT / DELETE 的存取 → 401"""
        self.register(self.client, "alice", "Password123!")
        self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": ""},
            headers=CSRF_HEADERS,
        )
        entry_id = self.client.get("/api/passwords").get_json()[0]["id"]
        self.logout(self.client)

        self.assertEqual(self.client.get(f"/api/passwords/{entry_id}/reveal").status_code, 401)
        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "N", "password": "p", "notes": ""},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 401)
        response = self.client.delete(f"/api/passwords/{entry_id}", headers=CSRF_HEADERS)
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
    # 密碼 CRUD 與 reveal
    # ------------------------------------------------------------------
    def test_password_crud_flow(self):
        """新增 → 列表（遮蔽 ******** 且解密可還原）→ 更新 → 刪除"""
        self.register(self.client, "alice", "MasterPass123")

        # 1. 新增
        response = self.client.post(
            "/api/passwords",
            json={"name": "Google", "password": "secret123", "notes": "Primary email"},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["ok"])

        # 2. 列表：password 欄一律遮蔽
        listing = self.client.get("/api/passwords").get_json()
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
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 200)
        listing = self.client.get("/api/passwords").get_json()
        self.assertEqual(listing[0]["name"], "Google Workspace")
        self.assertEqual(listing[0]["notes"], "Updated note")
        self.assertEqual(db.decryptPassword(db.readPassword("alice", entry_id)), "new_secret456")

        # 5. 刪除
        response = self.client.delete(f"/api/passwords/{entry_id}", headers=CSRF_HEADERS)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/passwords").get_json(), [])
        # 刪除後所有操作都應回 404
        self.assertEqual(self.client.get(f"/api/passwords/{entry_id}/reveal").status_code, 404)
        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "X", "password": "y", "notes": ""},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "not_found"})
        response = self.client.delete(f"/api/passwords/{entry_id}", headers=CSRF_HEADERS)
        self.assertEqual(response.status_code, 404)

    def test_reveal_endpoint(self):
        """reveal 端點回傳明文密碼；不存在的 id → 404"""
        self.register(self.client, "alice", "Password123!")
        self.client.post(
            "/api/passwords",
            json={"name": "GitHub", "password": "gh_secret", "notes": "work"},
            headers=CSRF_HEADERS,
        )
        entry_id = self.client.get("/api/passwords").get_json()[0]["id"]

        response = self.client.get(f"/api/passwords/{entry_id}/reveal")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"password": "gh_secret"})

        self.assertEqual(self.client.get("/api/passwords/9999/reveal").status_code, 404)

    def test_user_isolation(self):
        """使用者隔離：B 對 A 的條目 update / delete / reveal → 404"""
        # 使用者 A 建立一筆資料
        self.register(self.client, "alice", "Password123!")
        self.client.post(
            "/api/passwords",
            json={"name": "Google", "password": "alice_secret", "notes": ""},
            headers=CSRF_HEADERS,
        )
        entry_id = self.client.get("/api/passwords").get_json()[0]["id"]
        self.logout(self.client)

        # 使用者 B 嘗試跨帳號操作 → 一律 404（如同條目不存在）
        self.register(self.client, "bob", "Password123!")
        self.assertEqual(self.client.get("/api/passwords").get_json(), [])

        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "Hacked", "password": "x", "notes": ""},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "not_found"})

        response = self.client.delete(f"/api/passwords/{entry_id}", headers=CSRF_HEADERS)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.client.get(f"/api/passwords/{entry_id}/reveal").status_code, 404)

        # A 的資料未被破壞
        self.logout(self.client)
        self.login(self.client, "alice", "Password123!")
        self.assertEqual(db.decryptPassword(db.readPassword("alice", entry_id)), "alice_secret")

    # ------------------------------------------------------------------
    # CSRF 防護
    # ------------------------------------------------------------------
    def test_csrf_protection(self):
        """不帶 X-Requested-With 標頭的 POST → 403；跨站 Origin → 403"""
        response = self.client.post("/api/login", json={"username": "alice", "password": "Password123!"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

        # 帶了標頭但 Origin 來自其他站點 → 403
        response = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "Password123!"},
            headers={"X-Requested-With": "XMLHttpRequest", "Origin": "http://evil.example"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

        # 帶正確標頭與同站 Origin → 不因 CSRF 被拒（此例為未知使用者 404）
        response = self.client.post(
            "/api/login",
            json={"username": "ghost", "password": "Whatever123"},
            headers={"X-Requested-With": "XMLHttpRequest", "Origin": "http://localhost"},
        )
        self.assertEqual(response.status_code, 404)

    def test_csrf_protection_write_methods(self):
        """PUT / DELETE 不帶 X-Requested-With 標頭 → 403"""
        self.register(self.client, "alice", "Password123!")
        self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": ""},
            headers=CSRF_HEADERS,
        )
        entry_id = self.client.get("/api/passwords").get_json()[0]["id"]

        # PUT 不帶標頭 → 403
        response = self.client.put(
            f"/api/passwords/{entry_id}",
            json={"name": "N", "password": "p", "notes": ""},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

        # DELETE 不帶標頭 → 403
        response = self.client.delete(f"/api/passwords/{entry_id}")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json(), {"error": "csrf_check_failed"})

    # ------------------------------------------------------------------
    # 強密碼產生
    # ------------------------------------------------------------------
    def test_generate_endpoint(self):
        """預設長度 16 且字元類別齊全；length=3 → 400"""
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
        self.register(self.client, "alice", "Password123!")

        response = self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": "x" * 2001},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "notes_too_long"})

        response = self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": "x" * 2000},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 201)

    def test_payload_too_large(self):
        """超過 MAX_CONTENT_LENGTH（64KB）的請求主體 → 413 payload_too_large"""
        self.register(self.client, "alice", "Password123!")

        # 編碼後的 JSON 主體超過 64KB
        response = self.client.post(
            "/api/passwords",
            json={"name": "N", "password": "p", "notes": "x" * (64 * 1024)},
            headers=CSRF_HEADERS,
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json(), {"error": "payload_too_large"})

    # ------------------------------------------------------------------
    # 登入節流
    # ------------------------------------------------------------------
    def test_login_throttle(self):
        """連續 5 次失敗後，第 6 次即使密碼正確 → 429 too_many_attempts"""
        self.register(self.client, "thr", "RightPass123!")
        self.logout(self.client)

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
        self.logout(self.client)

        # 1. 失敗 3 次（尚未達 5 次上限，各回 401）
        for _ in range(3):
            self.assertEqual(self.login(self.client, "reset_user", "WrongPass").status_code, 401)

        # 2. 正確密碼登入成功，應重置該帳號的失敗計數
        self.assertEqual(self.login(self.client, "reset_user", "RightPass123!").status_code, 200)
        self.logout(self.client)

        # 3. 連續失敗 5 次應全部回 401（計數已清零，每次檢查時累計 < 5）
        for _ in range(5):
            response = self.login(self.client, "reset_user", "WrongPass")
            self.assertEqual(response.status_code, 401)

        # 4. 第 6 次失敗 → 429 too_many_attempts（鎖定仍正常作用）
        response = self.login(self.client, "reset_user", "WrongPass")
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.get_json(), {"error": "too_many_attempts"})

    # ------------------------------------------------------------------
    # 頁面路由
    # ------------------------------------------------------------------
    def test_index_page(self):
        """GET / 應回傳登入頁 HTML"""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Password Storage", response.data)


if __name__ == "__main__":
    # 執行所有以 test_ 開頭的測試方法
    unittest.main()
