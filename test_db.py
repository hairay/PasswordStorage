import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import db


class TestDatabase(unittest.TestCase):

    def setUp(self):
        # 建立臨時資料庫檔案進行隔離測試
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.temp_dir.name, "TestPasswordsDB")
        self.patcher = patch.object(db, "DB_PATH", self.db_file)
        self.patcher.start()
        db.createDB()

    def tearDown(self):
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_user_lifecycle(self):
        # 建立使用者
        db.createUser("alice", "Password123!")
        
        # 驗證登入成功
        self.assertEqual(db.loginUser("alice", "Password123!"), "yes")
        
        # 驗證密碼錯誤
        self.assertEqual(db.loginUser("alice", "WrongPass"), "no")
        
        # 驗證使用者不存在
        self.assertEqual(db.loginUser("bob", "Password123!"), "error")

    def test_duplicate_user(self):
        db.createUser("alice", "Password123!")
        with self.assertRaises(sqlite3.IntegrityError):
            db.createUser("alice", "OtherPassword")

    def test_input_validation(self):
        with self.assertRaises(ValueError):
            db.createUser("", "Password123!")
        with self.assertRaises(ValueError):
            db.createUser("alice", "   ")
        with self.assertRaises(ValueError):
            db.createUser("a" * 41, "Password123!")

    def test_password_crud(self):
        user = "alice"
        db.createUser(user, "MasterPass123")

        # 1. 建立密碼
        db.insertPasswordData(user, "Google", "secret123", "Primary email account")
        db.insertPasswordData(user, "GitHub", "gh_token_abc", "Work GitHub")

        # 2. 讀取密碼清單
        passwords = db.readPasswords(user)
        self.assertEqual(len(passwords), 2)
        google_id, google_name, google_enc_pass, google_notes = passwords[0]
        self.assertEqual(google_name, "Google")
        self.assertEqual(db.decryptPassword(google_enc_pass), "secret123")
        self.assertEqual(google_notes, "Primary email account")

        # 3. 讀取單筆密碼與備註
        enc_pass = db.readPassword(user, google_id)
        self.assertEqual(db.decryptPassword(enc_pass), "secret123")
        notes = db.readNotes(user, google_id)
        self.assertEqual(notes[0][0], "Primary email account")

        # 4. 更新密碼
        db.updatePassword(user, google_id, "Google Workspace", "new_secret456", "Updated note")
        updated_enc = db.readPassword(user, google_id)
        self.assertEqual(db.decryptPassword(updated_enc), "new_secret456")
        updated_notes = db.readNotes(user, google_id)
        self.assertEqual(updated_notes[0][0], "Updated note")

        # 5. 刪除密碼
        db.deletePassword(user, google_id)
        passwords_after = db.readPasswords(user)
        self.assertEqual(len(passwords_after), 1)
        self.assertEqual(passwords_after[0][1], "GitHub")


if __name__ == "__main__":
    unittest.main()
