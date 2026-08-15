# ==============================================================================
# 模組名稱：test_db.py
# 功能描述：資料庫層與加密邏輯的自動化單元測試（Unit Test）。
# 核心技術：
#   1. Python 內建 unittest 測試框架。
#   2. unittest.mock.patch：動態替換 db.DB_PATH 與 db.KEY_PATH，將測試導向臨時資料夾，避免污染真實資料庫。
#   3. tempfile.TemporaryDirectory：每次測試自動建立與銷毀隔離的臨時目錄。
# ==============================================================================

import os
import sqlite3
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet, InvalidToken
import db
import main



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
        self.key_file = Path(os.path.join(self.temp_dir.name, "TestPasswordsDB.key"))
        
        # 2. 使用 mock.patch 將 db.py 中的 DB_PATH 與 KEY_PATH 暫時指向這個臨時測試檔
        self.patcher_db = patch.object(db, "DB_PATH", self.db_file)
        self.patcher_key = patch.object(db, "KEY_PATH", self.key_file)
        self.patcher_db.start()
        self.patcher_key.start()
        
        # 3. 在臨時資料庫中建立表格架構 (USERS, PASSWORDS_DATA)
        db.createDB()

    def tearDown(self):
        """
        在執行『每個』測試方法後自動執行此清理工作（環境清理）。
        目的：停止 patch 替換並刪除臨時資料夾與檔案，保持環境乾淨。
        """
        self.patcher_db.stop()
        self.patcher_key.stop()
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

    # =========================================================================
    # 新增測試案例
    # =========================================================================

    def test_load_key_precedence(self):
        """
        1. 測試 _load_key() 於環境變數 PASSWORD_STORAGE_KEY 存在時的載入優先級：
           - 情境 A：當設定 PASSWORD_STORAGE_KEY 時，優先使用環境變數金鑰（即使檔案存在）。
           - 情境 B：當無環境變數但金鑰檔案存在時，讀取金鑰檔案內容。
           - 情境 C：當兩者皆無時，自動生成新金鑰並寫入金鑰檔案。
           - 情境 D：當金鑰格式無效時，正確拋出 RuntimeError。
        """
        env_key = Fernet.generate_key()
        file_key = Fernet.generate_key()

        # 情境 A：環境變數優先於檔案
        self.key_file.write_bytes(file_key + b"\n")
        with patch.dict(os.environ, {"PASSWORD_STORAGE_KEY": env_key.decode("ascii")}):
            loaded = db._load_key()
            self.assertEqual(loaded, env_key)

        # 情境 B：無環境變數，從檔案讀取（僅移除特定變數，不清空其他系統環境變數）
        with patch.dict(os.environ):
            os.environ.pop("PASSWORD_STORAGE_KEY", None)
            loaded = db._load_key()
            self.assertEqual(loaded, file_key)

        # 情境 C：檔案與環境變數皆無，自動生成並寫入檔案
        if self.key_file.exists():
            self.key_file.unlink()
        with patch.dict(os.environ):
            os.environ.pop("PASSWORD_STORAGE_KEY", None)
            loaded = db._load_key()
            self.assertTrue(self.key_file.exists())
            self.assertEqual(self.key_file.read_bytes().strip(), loaded)

        # 情境 D：無效金鑰格式拋出 RuntimeError
        with patch.dict(os.environ, {"PASSWORD_STORAGE_KEY": "invalid_key_string"}):
            with self.assertRaises(RuntimeError):
                db._load_key()

    def test_generate_strong_password_validation(self):
        """測試密碼產生器長度下限驗證與預設生成格式"""
        import main
        # 長度小於 4 時應引發 ValueError
        with self.assertRaises(ValueError):
            main.generate_strong_password(length=3)
        with self.assertRaises(ValueError):
            main.generate_strong_password(length=0)
        with self.assertRaises(ValueError):
            main.generate_strong_password(length=-5)

        # 正常長度生成驗證
        pwd = main.generate_strong_password(length=16)
        self.assertEqual(len(pwd), 16)
        self.assertTrue(any(c.islower() for c in pwd))
        self.assertTrue(any(c.isupper() for c in pwd))
        self.assertTrue(any(c.isdigit() for c in pwd))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in pwd))

    def test_invalid_token_and_decryption_error(self):
        """
        2. 測試無效 Token / 解密失敗時的例外捕獲與安全性處理：
           - 呼叫 decryptPassword 傳入損毀或偽造的 Token，應正確引發 InvalidToken 例外。
           - 呼叫 _verify_password 傳入損毀的 Token，應安全回傳 (False, False) 而不崩潰。
        """
        # 測試 decryptPassword 遭遇無效 Token 時拋出 InvalidToken
        with self.assertRaises(InvalidToken):
            db.decryptPassword(b"invalid_corrupted_token_data")

        # 測試 _verify_password 遭遇損毀的密碼時安全回傳 False
        is_matched, is_legacy = db._verify_password(b"invalid_token_blob", "some_password")
        self.assertFalse(is_matched)
        self.assertFalse(is_legacy)

        # 測試 _verify_password 遭遇格式錯誤的 PBKDF2 字串時安全回傳 False
        is_matched_pbkdf2, is_legacy_pbkdf2 = db._verify_password(b"pbkdf2_sha256$invalid$format", "some_password")
        self.assertFalse(is_matched_pbkdf2)
        self.assertFalse(is_legacy_pbkdf2)

    def test_legacy_password_auto_upgrade(self):
        """
        3. 測試舊版密碼格式（legacy，即 Fernet 對稱加密儲存）登入後的自動雜湊升級邏輯：
           - 在資料庫手動插入舊版格式的密碼（非 pbkdf2_sha256$ 開頭）。
           - 登入時驗證成功（回傳 "yes"）。
           - 登入後檢查資料庫，確認該密碼已自動被重新雜湊升級為 PBKDF2 格式。
           - 再次登入確認升級後仍能正確驗證身分。
        """
        user = "legacy_alice"
        password = "OldSchoolPassword999!"

        # 模擬舊版本資料庫：密碼直接以 Fernet 對稱加密儲存
        legacy_blob = db._encrypt_password(password)

        conn = sqlite3.connect(self.db_file)
        conn.execute("INSERT INTO USERS (USER, PASSWORD) VALUES (?, ?)", (user, legacy_blob))
        conn.commit()
        conn.close()

        # 1. 使用舊版密碼登入，應驗證成功
        login_result = db.loginUser(user, password)
        self.assertEqual(login_result, "yes")

        # 2. 檢查資料庫中儲存的密碼，確認是否已自動升級為 PBKDF2 格式
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        cursor.execute("SELECT PASSWORD FROM USERS WHERE USER=?", (user,))
        upgraded_password_blob = cursor.fetchone()[0]
        conn.close()

        # 驗證升級後的密碼以 pbkdf2_sha256$ 開頭
        self.assertTrue(upgraded_password_blob.startswith(b"pbkdf2_sha256$"))

        # 3. 升級後再次登入，驗證新雜湊值仍可正常登入
        second_login_result = db.loginUser(user, password)
        self.assertEqual(second_login_result, "yes")

        # 4. 輸入錯誤密碼應被拒絕
        wrong_login_result = db.loginUser(user, "WrongPassword!")
        self.assertEqual(wrong_login_result, "no")


class TestGUI(unittest.TestCase):
    """Tkinter 圖形介面建構與彈跳視窗生命週期測試案例"""

    def setUp(self):
        """準備測試環境：臨時資料庫與隱藏的 Tkinter 視窗實例"""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_file = os.path.join(self.temp_dir.name, "TestPasswordsDB")
        self.key_file = Path(os.path.join(self.temp_dir.name, "TestPasswordsDB.key"))

        self.patcher_db = patch.object(db, "DB_PATH", self.db_file)
        self.patcher_key = patch.object(db, "KEY_PATH", self.key_file)
        self.patcher_db.start()
        self.patcher_key.start()
        db.createDB()

        # 建立隱藏的 Tkinter 根視窗（避免彈出干擾）
        self.root = tk.Tk()
        self.root.withdraw()
        self.app = main.MainApplication(self.root)

    def tearDown(self):
        """清理視窗與臨時測試環境"""
        try:
            self.root.destroy()
        except Exception:
            pass
        self.patcher_db.stop()
        self.patcher_key.stop()
        self.temp_dir.cleanup()

    def test_edit_password_window_construction(self):
        """測試 editPassword 編輯視窗建構、字典選項、資料填入流程正常且無 NameError / TypeError"""
        user = "alice"
        master_pass = "Password123!"
        db.createUser(user, master_pass)
        db.insertPasswordData(user, "GitHub", "token_xyz", "My secret token")

        # 模擬使用者登入並開啟保險庫主視窗
        self.app.user.set(user)
        self.app.passwordStorageWindow()

        # 選取密碼列表中的項目
        items = self.app.passwordsList.get_children()
        self.assertEqual(len(items), 1)
        self.app.passwordsList.selection_set(items[0])

        # 呼叫 editPassword()，驗證是否能正常建構編輯視窗（防範如 unquoted key 或 UI 語法錯誤）
        self.app.editPassword()

        # 驗證是否成功建立了編輯子視窗 (Toplevel)
        top_levels = [child for child in self.app.passwordsScreen.winfo_children() if isinstance(child, tk.Toplevel)]
        self.assertTrue(len(top_levels) > 0)
        edit_win = top_levels[-1]
        self.assertEqual(edit_win.title(), "Edit Password")

    def test_read_notes_window_construction(self):
        """測試 readNotes 備註彈跳視窗建構與唯讀文字框初始化流程正常"""
        user = "bob"
        master_pass = "Password123!"
        db.createUser(user, master_pass)
        db.insertPasswordData(user, "Google", "pass123", "Important backup notes")

        self.app.user.set(user)
        self.app.passwordStorageWindow()

        items = self.app.passwordsList.get_children()
        self.assertEqual(len(items), 1)
        self.app.passwordsList.selection_set(items[0])

        # 呼叫 readNotes (傳入 None 作為 event)
        self.app.readNotes(None)

        top_levels = [child for child in self.app.passwordsScreen.winfo_children() if isinstance(child, tk.Toplevel)]
        self.assertTrue(len(top_levels) > 0)
        notes_win = top_levels[-1]
        self.assertEqual(notes_win.title(), "Notes - Google")


if __name__ == "__main__":
    # 執行所有以 test_ 開頭的測試方法
    unittest.main()


