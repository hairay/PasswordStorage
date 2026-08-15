# ==============================================================================
# 模組名稱：test_db.py
# 功能描述：資料庫層與加密邏輯的自動化單元測試（Unit Test）。
# 核心技術：
#   1. Python 內建 unittest 測試框架。
#   2. unittest.mock.patch：動態替換 db.DB_PATH，將測試導向臨時資料夾，避免污染真實資料庫。
#   3. tempfile.TemporaryDirectory：每次測試自動建立與銷毀隔離的臨時目錄。
# ==============================================================================

import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import db


class TestDatabase(unittest.TestCase):
    """資料庫操作與加密核心邏輯的測試案例類別"""

    def setUp(self):
        """
        在執行『每個』測試方法前自動執行此設定（環境準備）。
        目的：建立全新的臨時資料庫，確保各個測試案例互相獨立，不會互相干擾。
        """
        # 1. 建立一個臨時資料夾
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.temp_dir.name, "TestPasswordsDB")
        
        # 2. 使用 mock.patch 將 db.py 中的 DB_PATH 暫時指向這個臨時測試檔
        self.patcher = patch.object(db, "DB_PATH", self.db_file)
        self.patcher.start()
        
        # 3. 在臨時資料庫中建立表格架構 (USERS, PASSWORDS_DATA)
        db.createDB()

    def tearDown(self):
        """
        在執行『每個』測試方法後自動執行此清理工作（環境清理）。
        目的：停止 patch 替換並刪除臨時資料夾與檔案，保持環境乾淨。
        """
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_user_lifecycle(self):
        """測試使用者帳號的完整生命週期：註冊、正確登入、密碼錯誤、帳號不存在"""
        # 1. 建立測試使用者 alice
        db.createUser("alice", "Password123!")
        
        # 2. 驗證正確帳號密碼登入成功（回傳 "yes"）
        self.assertEqual(db.loginUser("alice", "Password123!"), "yes")
        
        # 3. 驗證密碼輸入錯誤時拒絕登入（回傳 "no"）
        self.assertEqual(db.loginUser("alice", "WrongPass"), "no")
        
        # 4. 驗證查詢未註冊的使用者帳號（回傳 "error"）
        self.assertEqual(db.loginUser("bob", "Password123!"), "error")

    def test_duplicate_user(self):
        """測試重複建立相同帳號時，資料庫是否正確拋出主鍵衝突例外 (IntegrityError)"""
        db.createUser("alice", "Password123!")
        # 預期再次建立同名帳號時會引發 sqlite3.IntegrityError 例外
        with self.assertRaises(sqlite3.IntegrityError):
            db.createUser("alice", "OtherPassword")

    def test_input_validation(self):
        """測試輸入欄位合法性檢查（空白字串、純空格字串、超長字串）是否正確拋出 ValueError"""
        # 測試 1：帳號為空字串
        with self.assertRaises(ValueError):
            db.createUser("", "Password123!")
        
        # 測試 2：密碼全為空格
        with self.assertRaises(ValueError):
            db.createUser("alice", "   ")
        
        # 測試 3：帳號超過 40 字元長度上限
        with self.assertRaises(ValueError):
            db.createUser("a" * 41, "Password123!")

    def test_password_crud(self):
        """測試密碼資料的 CRUD 完整流程：Create(新增)、Read(讀取)、Update(修改)、Delete(刪除)"""
        user = "alice"
        db.createUser(user, "MasterPass123")

        # -------------------------------------------------------------
        # 1. Create (新增)：新增兩筆密碼紀錄（Google、GitHub）
        # -------------------------------------------------------------
        db.insertPasswordData(user, "Google", "secret123", "Primary email account")
        db.insertPasswordData(user, "GitHub", "gh_token_abc", "Work GitHub")

        # -------------------------------------------------------------
        # 2. Read (讀取清單)：讀取 alice 的所有密碼，驗證資料筆數與解密內容
        # -------------------------------------------------------------
        passwords = db.readPasswords(user)
        self.assertEqual(len(passwords), 2)
        google_id, google_name, google_enc_pass, google_notes = passwords[0]
        self.assertEqual(google_name, "Google")
        # 驗證資料庫中的 BLOB 經過解密後，能還原回原始密碼明文
        self.assertEqual(db.decryptPassword(google_enc_pass), "secret123")
        self.assertEqual(google_notes, "Primary email account")

        # -------------------------------------------------------------
        # 3. Read Single (讀取單筆)：讀取指定 ID 的密碼與備註
        # -------------------------------------------------------------
        enc_pass = db.readPassword(user, google_id)
        self.assertEqual(db.decryptPassword(enc_pass), "secret123")
        notes = db.readNotes(user, google_id)
        self.assertEqual(notes[0][0], "Primary email account")

        # -------------------------------------------------------------
        # 4. Update (修改)：更新 Google 的名稱、密碼與備註
        # -------------------------------------------------------------
        db.updatePassword(user, google_id, "Google Workspace", "new_secret456", "Updated note")
        updated_enc = db.readPassword(user, google_id)
        self.assertEqual(db.decryptPassword(updated_enc), "new_secret456")
        updated_notes = db.readNotes(user, google_id)
        self.assertEqual(updated_notes[0][0], "Updated note")

        # -------------------------------------------------------------
        # 5. Delete (刪除)：刪除 Google 紀錄，確認清單只剩下 GitHub
        # -------------------------------------------------------------
        db.deletePassword(user, google_id)
        passwords_after = db.readPasswords(user)
        self.assertEqual(len(passwords_after), 1)
        self.assertEqual(passwords_after[0][1], "GitHub")


if __name__ == "__main__":
    # 執行所有以 test_ 開頭的測試方法
    unittest.main()

