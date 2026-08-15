# ==============================================================================
# 模組名稱：main.py
# 功能描述：密碼管理器的圖形使用者介面（Tkinter GUI）主程式。
# 核心功能：
#   1. 使用者登入與自動註冊流程。
#   2. 密碼保險庫主介面：新增密碼、強密碼隨機生成、即時搜尋過濾。
#   3. 密碼清單 Treeview 表格展示、隱藏遮蔽（********）。
#   4. 剪貼簿一鍵複製（密碼／名稱）、雙擊彈出詳細備註、編輯視窗與右鍵選單。
# ==============================================================================

import secrets
import sqlite3
import string
import tkinter as tk
from tkinter import messagebox, ttk

from cryptography.fernet import InvalidToken
import db


def generate_strong_password(length=16):
    """
    產生包含大小寫字母、數字及特殊符號的密碼學安全隨機強密碼。
    :param length: 密碼字元長度（預設為 16，至少需 4 字元以容納 4 種字元集合）
    :return: 符合安全性條件的強密碼字串
    """
    if length < 4:
        raise ValueError("Password length must be at least 4 characters")

    # 定義所有可用字元集（英文字母大小寫 + 數字 + 特殊符號）
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        # 使用 secrets 模組進行密碼學安全的隨機選取（比 random 模組更安全）
        pwd = "".join(secrets.choice(chars) for _ in range(length))
        # 確保密碼同時滿足 4 個條件：至少 1 個小寫字母、1 個大寫字母、1 個數字、1 個特殊字元
        if (
            any(c.islower() for c in pwd)
            and any(c.isupper() for c in pwd)
            and any(c.isdigit() for c in pwd)
            and any(c in "!@#$%^&*()-_=+" for c in pwd)
        ):
            return pwd


class MainApplication:
    """
    密碼管理器主應用程式類別。
    負責掌管登入視窗、主儲存視窗與所有子視窗的 UI 與事件處理。
    """

    def __init__(self, master):
        """
        初始化登入視窗介面。
        :param master: Tkinter 根視窗 (tk.Tk 實例)
        """
        # --- 1. UI 色彩主題配置（現代深色系 Slate 風格）---
        self.colors = {
            "background": "#0f172a",      # 主背景深藍灰
            "surface": "#1e293b",         # 卡片/面板背景
            "surface_light": "#334155",   # 淺色次級表面
            "text": "#f8fafc",            # 主要文字顏色（亮白）
            "muted": "#94a3b8",           # 次要/提示文字（淺灰藍）
            "accent": "#38bdf8",          # 強調主色（天空藍）
            "accent_dark": "#0284c7",     # 強調色按下時深色
            "input": "#f8fafc",           # 輸入框背景色
            "input_text": "#0f172a",      # 輸入框文字色
            "danger": "#ef4444",          # 危險操作顏色（紅色）
            "danger_dark": "#dc2626",     # 危險操作深紅
        }
        self.large_font = ('Segoe UI', 18)
        self.small_font = ('Segoe UI', 10)

        # Tkinter 響應式字串變數（用於綁定輸入框內容）
        self.user = tk.StringVar()
        self.password = tk.StringVar()
        self._clipboard_timer = None  # 剪貼簿自動清除排程計時器 ID

        # --- 2. 視窗基礎屬性設定 ---
        self.master = master
        self.master.title("Password Storage")
        self.master.geometry("560x520")     # 設定初始寬高
        self.master.resizable(False, False) # 禁止調整視窗大小
        self.master.configure(bg=self.colors["background"])
        self.master.option_add("*Font", self.small_font)

        # --- 3. ttk 表格風格設定 (Treeview Style) ---
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.style.configure(
            "App.Treeview",
            background=self.colors["surface"], fieldbackground=self.colors["surface"],
            foreground=self.colors["text"], rowheight=34, borderwidth=0,
            font=("Segoe UI", 10),
        )
        self.style.configure(
            "App.Treeview.Heading", background=self.colors["surface_light"],
            foreground=self.colors["text"], relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        self.style.map(
            "App.Treeview",
            background=[("selected", self.colors["accent_dark"])],
            foreground=[("selected", "white")],
        )

        # --- 4. 登入視窗元件排版 (Grid 佈局) ---
        # 主標題
        self.loginLabel = tk.Label(
            self.master, text="Password Storage", font=('Segoe UI', 26, 'bold'),
            bg=self.colors["background"], fg=self.colors["text"]
        )
        self.loginLabel.grid(row=0, column=0, columnspan=3, pady=(48, 8))

        # 副標題說明
        self.loginSubtitle = tk.Label(
            self.master, text="Secure local vault", font=('Segoe UI', 11),
            bg=self.colors["background"], fg=self.colors["muted"]
        )
        self.loginSubtitle.grid(row=1, column=0, columnspan=3, pady=(0, 28))

        # 使用者名稱標籤與輸入框
        self.userLabel = tk.Label(
            self.master, text="Username", font=('Segoe UI', 11, 'bold'),
            bg=self.colors["background"], fg=self.colors["text"]
        )
        self.userLabel.grid(row=2, column=0, columnspan=3, sticky=tk.W, padx=92, pady=(0, 7))

        self.userEntry = tk.Entry(
            self.master, textvariable=self.user, font=self.large_font,
            bg=self.colors["input"], fg=self.colors["input_text"],
            insertbackground=self.colors["input_text"], relief="flat", bd=0,
        )
        self.userEntry.grid(row=3, column=0, padx=88, pady=(0, 20), columnspan=3, sticky=tk.E+tk.W)
        self.userEntry.config(justify="left")

        # 登入密碼標籤與輸入框（show="*" 隱藏密碼字元）
        self.passwordLabel = tk.Label(
            self.master, text="Password", font=('Segoe UI', 11, 'bold'),
            bg=self.colors["background"], fg=self.colors["text"]
        )
        self.passwordLabel.grid(row=4, column=0, columnspan=3, sticky=tk.W, padx=92, pady=(0, 7))

        self.passwordEntry = tk.Entry(
            self.master, textvariable=self.password, font=self.large_font,
            bg=self.colors["input"], fg=self.colors["input_text"],
            insertbackground=self.colors["input_text"], relief="flat", bd=0,
        )
        self.passwordEntry.grid(row=5, column=0, padx=88, pady=(0, 28), columnspan=3, sticky=tk.E+tk.W)
        self.passwordEntry.config(show="*", justify="left")

        # 鍵盤事件綁定：在帳號或密碼框按 Enter 直接登入
        self.passwordEntry.bind("<Return>", lambda event: self.log_in())
        self.userEntry.bind("<Return>", lambda event: self.log_in())

        # 登入按鈕
        self.buttonLog = tk.Button(
            self.master, text="Sign in", width=34, height=2, cursor="hand2",
            font=('Segoe UI', 11, 'bold'), bg=self.colors["accent"],
            fg=self.colors["background"], activebackground=self.colors["accent_dark"],
            activeforeground="white", relief="flat", bd=0,
            command=self.log_in
        )
        self.buttonLog.grid(row=6, column=0, columnspan=3, padx=88, pady=0, sticky=tk.E+tk.W)

        # 監聽字串變動，限制帳號與密碼長度最多 40 字元
        self.user.trace("w", lambda *args: self.character_limit(self.user))
        self.password.trace("w", lambda *args: self.character_limit(self.password))

    def log_in(self):
        """
        執行使用者登入驗證流程：
        - 驗證成功：開啟密碼保險庫主視窗。
        - 密碼錯誤：提示錯誤。
        - 帳號不存在：彈出對話框詢問是否立即建立新帳號（自動註冊）。
        """
        try:
            # 呼叫 db.py 的 loginUser 進行身分驗證
            value = db.loginUser(self.user.get(), self.password.get())
        except ValueError as error:
            messagebox.showwarning("Invalid login", str(error))
            return
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return

        if value == "yes":
            # 登入成功：清除密碼暫存，開啟密碼視窗
            self.password.set("")
            self.passwordStorageWindow()
        elif value == "no":
            # 密碼錯誤
            messagebox.showwarning("Incorrect Password", "You typed a wrong password")
        elif value == "error":
            # 使用者不存在：詢問是否自動建立新帳號
            answer = messagebox.askquestion("Unregistered User", "Do you want to create a new one?")
            if answer == "yes":
                try:
                    db.createUser(self.user.get(), self.password.get())
                except ValueError as error:
                    messagebox.showwarning("Invalid account", str(error))
                    return
                except sqlite3.IntegrityError:
                    messagebox.showwarning("Account exists", "This username is already in use.")
                    return
                except sqlite3.Error as error:
                    messagebox.showerror("Database error", str(error))
                    return
                # 建立完成後直接進入保險庫視窗
                self.password.set("")
                self.passwordStorageWindow()

    def passwordStorageWindow(self):
        """
        主保險庫視窗：
        - 上半部 (frame1)：新增密碼表單（名稱、密碼、隨機生成按鈕、備註與儲存按鈕）。
        - 下半部 (frame2)：即時搜尋列、密碼清單表格 (Treeview)、操作按鈕列與右鍵選單。
        """
        self.newNameList = tk.StringVar()
        self.newPasswordList = tk.StringVar()
        self.searchQuery = tk.StringVar()
        self.tempList = []  # 存放目前使用者的所有密碼資料快取

        # 隱藏原登入視窗，開啟保險庫主視窗 (Toplevel)
        self.master.withdraw()
        self.passwordsScreen = tk.Toplevel(self.master)
        self.passwordsScreen.title("Your Passwords")
        self.passwordsScreen.configure(bg=self.colors["background"])
        self.passwordsScreen.resizable(False, False)

        # 建立上下兩個主要面板 Frame
        self.frame1 = tk.Frame(self.passwordsScreen, bg=self.colors["surface"], padx=24, pady=20)  # 上方：新增密碼區
        self.frame1.pack(fill="x", padx=20, pady=(20, 10))
        self.frame2 = tk.Frame(self.passwordsScreen, bg=self.colors["background"], padx=20, pady=4)  # 下方：密碼列表區
        self.frame2.pack(fill="both", expand=True)

        # -------------------------------------------------------------
        # === 上半部：新增密碼表單 (frame1) ===
        # -------------------------------------------------------------
        self.addPasswordLabel = tk.Label(
            self.frame1, text="Add New Password", font=('Segoe UI', 18, 'bold'),
            bg=self.colors["surface"], fg=self.colors["text"]
        )
        self.addPasswordLabel.grid(row=0, column=0, columnspan=3, sticky=tk.W, pady=(0, 16))

        # 1. 服務／名稱 (Name)
        self.nameLabel = tk.Label(self.frame1, text="Name", font=self.small_font, bg=self.colors["surface"], fg=self.colors["muted"])
        self.nameLabel.grid(row=1, column=0, sticky=tk.E, padx=(0, 12))

        self.nameEntry = tk.Entry(
            self.frame1, font=('Segoe UI', 12), textvariable=self.newNameList,
            bg=self.colors["input"], fg=self.colors["input_text"], relief="flat", bd=0,
        )
        self.nameEntry.grid(row=1, column=1, ipady=5, sticky=tk.E+tk.W, columnspan=2)
        self.nameEntry.config(justify="left")

        # 2. 密碼 (Password) + 快速產生按鈕
        self.passwordLabel = tk.Label(self.frame1, text="Password", font=self.small_font, bg=self.colors["surface"], fg=self.colors["muted"])
        self.passwordLabel.grid(row=2, column=0, sticky=tk.E, padx=(0, 12), pady=8)

        pass_box = tk.Frame(self.frame1, bg=self.colors["surface"])
        pass_box.grid(row=2, column=1, columnspan=2, sticky=tk.E+tk.W, pady=8)

        self.newPassEntry = tk.Entry(
            pass_box, font=('Segoe UI', 12), textvariable=self.newPasswordList,
            bg=self.colors["input"], fg=self.colors["input_text"], relief="flat", bd=0,
        )
        self.newPassEntry.pack(side="left", fill="x", expand=True, ipady=5)
        self.newPassEntry.config(justify="left")

        # ⚡ 產生隨機強密碼按鈕
        self.generateBtn = tk.Button(
            pass_box, text="⚡ Generate", cursor="hand2", font=('Segoe UI', 9, 'bold'),
            bg=self.colors["surface_light"], fg=self.colors["accent"],
            activebackground=self.colors["accent_dark"], activeforeground="white",
            relief="flat", bd=0, padx=8,
            command=lambda: self.newPasswordList.set(generate_strong_password())
        )
        self.generateBtn.pack(side="right", padx=(8, 0), ipady=4)

        # 3. 備註 (Notes) - 多行文字輸入框與捲軸
        self.noteLabel = tk.Label(self.frame1, text="Notes", font=self.small_font, bg=self.colors["surface"], fg=self.colors["muted"])
        self.noteLabel.grid(row=3, column=0, sticky=tk.N+tk.E, padx=(0, 12))

        note_container = tk.Frame(self.frame1, bg=self.colors["surface"])
        note_container.grid(row=3, column=1, columnspan=2, sticky=tk.E+tk.W, pady=(0, 12))

        self.noteText = tk.Text(note_container, width=32, height=3, font=('Segoe UI', 11), relief="flat", bd=0, wrap="word")
        self.noteText.pack(side="left", fill="x", expand=True)
        self.scrollVertNoteText = tk.Scrollbar(note_container, command=self.noteText.yview)
        self.scrollVertNoteText.pack(side="right", fill="y")
        self.noteText.config(yscrollcommand=self.scrollVertNoteText.set)

        # 4. 儲存按鈕
        self.savePasswordButton = tk.Button(
            self.frame1, text="Save New Password", height=2, cursor="hand2",
            font=('Segoe UI', 10, 'bold'), bg=self.colors["accent"], fg=self.colors["background"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            command=self.insertNewPassword
        )
        self.savePasswordButton.grid(row=4, column=1, columnspan=2, sticky=tk.E+tk.W, pady=(4, 0))

        # -------------------------------------------------------------
        # === 下半部：密碼列表與搜尋 (frame2) ===
        # -------------------------------------------------------------
        header_frame = tk.Frame(self.frame2, bg=self.colors["background"])
        header_frame.pack(fill="x", pady=(0, 8))

        tk.Label(
            header_frame, text="Passwords List", font=('Segoe UI', 18, 'bold'),
            bg=self.colors["background"], fg=self.colors["text"]
        ).pack(side="left")

        # 🔍 即時搜尋框
        search_container = tk.Frame(header_frame, bg=self.colors["background"])
        search_container.pack(side="right")

        tk.Label(
            search_container, text="🔍 Search:", font=self.small_font,
            bg=self.colors["background"], fg=self.colors["muted"]
        ).pack(side="left", padx=(0, 6))

        self.searchEntry = tk.Entry(
            search_container, textvariable=self.searchQuery, font=('Segoe UI', 10),
            bg=self.colors["input"], fg=self.colors["input_text"], relief="flat", bd=0, width=20
        )
        self.searchEntry.pack(side="left", ipady=3)
        # 當搜尋字串變化時，自動觸發即時過濾
        self.searchQuery.trace("w", lambda *args: self.filterPasswords())

        # Treeview 表格與捲軸
        tree_frame = tk.Frame(self.frame2, bg=self.colors["background"])
        tree_frame.pack(fill="both", expand=True)

        self.cols = ('Password', 'Notes')
        self.passwordsList = ttk.Treeview(tree_frame, columns=self.cols, style="App.Treeview", height=7)
        self.scrollVertPasswordsList = tk.Scrollbar(tree_frame, command=self.passwordsList.yview)
        self.passwordsList.config(yscrollcommand=self.scrollVertPasswordsList.set)

        # 設定欄位標題與寬度
        self.passwordsList.heading("#0", text="Name")
        self.passwordsList.column("#0", width=180)
        self.passwordsList.heading("Password", text="Password")
        self.passwordsList.column("Password", width=160)
        self.passwordsList.heading("Notes", text="Notes")
        self.passwordsList.column("Notes", width=280)

        self.passwordsList.pack(side="left", fill="both", expand=True)
        self.scrollVertPasswordsList.pack(side="right", fill="y")

        # -------------------------------------------------------------
        # === 操作按鈕工具列 (Action Bar) ===
        # -------------------------------------------------------------
        action_bar = tk.Frame(self.frame2, bg=self.colors["background"])
        action_bar.pack(fill="x", pady=(10, 16))

        # 複製密碼
        self.copyPassBtn = tk.Button(
            action_bar, text="📋 Copy Password", cursor="hand2",
            font=('Segoe UI', 10, 'bold'), bg=self.colors["surface_light"], fg=self.colors["text"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            padx=12, pady=6, command=self.copySelectedPassword
        )
        self.copyPassBtn.pack(side="left", padx=(0, 8))

        # 複製名稱
        self.copyNameBtn = tk.Button(
            action_bar, text="📋 Copy Name", cursor="hand2",
            font=('Segoe UI', 10), bg=self.colors["surface"], fg=self.colors["text"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            padx=12, pady=6, command=self.copySelectedName
        )
        self.copyNameBtn.pack(side="left", padx=(0, 8))

        # 編輯按鈕
        self.editBtn = tk.Button(
            action_bar, text="✏️ Edit", cursor="hand2",
            font=('Segoe UI', 10), bg=self.colors["surface"], fg=self.colors["text"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            padx=12, pady=6, command=self.editPassword
        )
        self.editBtn.pack(side="left", padx=(0, 8))

        # 刪除按鈕
        self.deleteBtn = tk.Button(
            action_bar, text="🗑️ Delete", cursor="hand2",
            font=('Segoe UI', 10), bg=self.colors["surface"], fg=self.colors["danger"],
            activebackground=self.colors["danger_dark"], activeforeground="white", relief="flat", bd=0,
            padx=12, pady=6, command=lambda: self.deleterow(None)
        )
        self.deleteBtn.pack(side="right")

        # -------------------------------------------------------------
        # === 滑鼠右鍵快顯選單 (Context Menu) ===
        # -------------------------------------------------------------
        self.contextMenu = tk.Menu(
            self.passwordsScreen, tearoff=0, bg=self.colors["surface"], fg=self.colors["text"],
            activebackground=self.colors["accent_dark"], activeforeground="white",
            font=('Segoe UI', 10)
        )
        self.contextMenu.add_command(label="📋 Copy Password", command=self.copySelectedPassword)
        self.contextMenu.add_command(label="📋 Copy Name", command=self.copySelectedName)
        self.contextMenu.add_separator()
        self.contextMenu.add_command(label="✏️ Edit Password", command=self.editPassword)
        self.contextMenu.add_command(label="🗑️ Delete Password", command=lambda: self.deleterow(None))

        # -------------------------------------------------------------
        # === 事件綁定 (Event Bindings) ===
        # -------------------------------------------------------------
        self.passwordsList.bind("<Double-1>", self.readNotes)          # 雙擊左鍵：檢視完整備註
        self.passwordsList.bind("<BackSpace>", self.deleterow)         # Backspace 鍵：刪除所選項
        self.passwordsList.bind("<Delete>", self.deleterow)            # Delete 鍵：刪除所選項
        self.passwordsList.bind("<Button-3>", self.showContextMenu)    # 滑鼠右鍵：彈出選單

        # 限制字數監聽
        self.newNameList.trace("w", lambda *args: self.character_limit(self.newNameList))
        self.newPasswordList.trace("w", lambda *args: self.character_limit(self.newPasswordList))

        # 監聽關閉視窗事件
        self.passwordsScreen.protocol("WM_DELETE_WINDOW", self.on_closing)
        
        # 載入並渲染資料表
        self.passwordTabler()

    def showContextMenu(self, event):
        """點擊滑鼠右鍵時，自動選取該列並彈出右鍵選單"""
        row_id = self.passwordsList.identify_row(event.y)
        if row_id:
            self.passwordsList.selection_set(row_id)
            self.contextMenu.post(event.x_root, event.y_root)

    def character_limit(self, entry_text):
        """限制 StringVar 字串長度最長為 40 字元"""
        value = entry_text.get()
        if len(value) > 40:
            entry_text.set(value[:40])

    def toggle_password_visibility(self, entry, button):
        """切換密碼輸入框的顯示／隱藏狀態（明文 vs 星號 *）"""
        if entry.cget("show") == "*":
            entry.config(show="")
            button.config(text="Hide")
        else:
            entry.config(show="*")
            button.config(text="Show")

    def copySelectedPassword(self):
        """將所選密碼解密後複製至系統剪貼簿，並在 30 秒後自動清除剪貼簿內容"""
        selection = self.passwordsList.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a password to copy.")
            return
        password_id = int(selection[0])
        try:
            encrypted_password = db.readPassword(self.user.get(), password_id)
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return

        if encrypted_password is None:
            messagebox.showerror("Error", "The selected password no longer exists.")
            return
        try:
            decrypted = db.decryptPassword(encrypted_password)
            self.master.clipboard_clear()
            self.master.clipboard_append(decrypted)
            self.master.update()

            # 若先前已有剪貼簿清除排程，先取消舊排程
            if self._clipboard_timer is not None:
                self.master.after_cancel(self._clipboard_timer)

            # 定義 30 秒後自動清除剪貼簿（若剪貼簿內容仍是此密碼才清除，避免誤清使用者後續複製的其他資料）
            def _auto_clear(target_pwd=decrypted):
                try:
                    if self.master.clipboard_get() == target_pwd:
                        self.master.clipboard_clear()
                except tk.TclError:
                    pass  # 剪貼簿為空或讀取異常時忽略
                self._clipboard_timer = None

            self._clipboard_timer = self.master.after(30000, _auto_clear)
            messagebox.showinfo("Copied", "Password copied to clipboard!\n(It will be automatically cleared in 30 seconds)")
        except (InvalidToken, UnicodeDecodeError):
            messagebox.showerror("Error", "The selected password cannot be decrypted.")

    def copySelectedName(self):
        """將所選項目的名稱複製至系統剪貼簿"""
        selection = self.passwordsList.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select an entry to copy.")
            return
        name = self.passwordsList.item(selection[0], "text")
        self.master.clipboard_clear()
        self.master.clipboard_append(name)
        self.master.update()
        messagebox.showinfo("Copied", f"Name '{name}' copied to clipboard!")

    def readNotes(self, event):
        """雙擊密碼列時，彈出支援捲動的視窗顯示完整備註內容"""
        selection = self.passwordsList.selection()
        if not selection:
            return
        password_id = int(selection[0])
        name = self.passwordsList.item(selection[0], "text")
        try:
            notes = db.readNotes(self.user.get(), password_id)
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return

        if notes:
            note_content = notes[0][0] if notes[0][0] else "(No notes recorded)"
            notes_win = tk.Toplevel(self.passwordsScreen)
            notes_win.title(f"Notes - {name}")
            notes_win.configure(bg=self.colors["background"])
            notes_win.resizable(False, False)

            frame = tk.Frame(notes_win, bg=self.colors["surface"], padx=18, pady=18)
            frame.pack(padx=18, pady=18)

            tk.Label(
                frame, text=f"Notes for {name}", font=('Segoe UI', 12, 'bold'),
                bg=self.colors["surface"], fg=self.colors["text"]
            ).pack(anchor="w", pady=(0, 10))

            text_box = tk.Frame(frame, bg=self.colors["surface"])
            text_box.pack(fill="both", expand=True)

            text_widget = tk.Text(
                text_box, width=45, height=8, font=('Segoe UI', 11),
                bg=self.colors["surface_light"], fg=self.colors["text"],
                relief="flat", bd=0, wrap="word"
            )
            scroll = tk.Scrollbar(text_box, command=text_widget.yview)
            text_widget.config(yscrollcommand=scroll.set)

            text_widget.insert("1.0", note_content)
            text_widget.config(state="disabled")  # 設為唯讀

            text_widget.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")

            close_btn = tk.Button(
                notes_win, text="Close", width=12, cursor="hand2",
                font=('Segoe UI', 10, 'bold'), bg=self.colors["accent"],
                fg=self.colors["background"], activebackground=self.colors["accent_dark"],
                activeforeground="white", relief="flat", bd=0,
                command=notes_win.destroy
            )
            close_btn.pack(pady=(0, 18))
            notes_win.bind("<Escape>", lambda e: notes_win.destroy())

    def deleterow(self, event):
        """刪除所選取的密碼紀錄（需經使用者確認）"""
        row_selected = self.passwordsList.selection()
        if not row_selected:
            return
        password_id = int(row_selected[0])
        name = self.passwordsList.item(row_selected[0], "text")

        answer = messagebox.askquestion("Delete Password", f"Are you sure you want to delete '{name}'?")
        if answer == "yes":
            try:
                db.deletePassword(self.user.get(), password_id)
            except sqlite3.Error as error:
                messagebox.showerror("Database error", str(error))
                return
            self.passwordTabler()  # 重新載入列表

    def editPassword(self):
        """彈出編輯視窗，修改所選密碼的名稱、密碼與備註"""
        selection = self.passwordsList.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select a password to edit")
            return
        password_id = int(selection[0])
        old_name = self.passwordsList.item(selection[0], "text")
        try:
            encrypted_password = db.readPassword(self.user.get(), password_id)
            notes = db.readNotes(self.user.get(), password_id)
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return

        if encrypted_password is None:
            messagebox.showerror("Password unavailable", "The selected password no longer exists.")
            return
        try:
            current_password = db.decryptPassword(encrypted_password)
        except (InvalidToken, UnicodeDecodeError):
            messagebox.showerror("Password unavailable", "The selected password cannot be decrypted.")
            return
        current_notes = notes[0][0] if notes else ""

        # 建立編輯彈跳視窗
        edit_win = tk.Toplevel(self.passwordsScreen)
        edit_win.title("Edit Password")
        edit_win.configure(bg=self.colors["background"])
        edit_win.resizable(False, False)

        label_options = {"font": self.small_font, "bg": self.colors["background"], "fg": self.colors["muted"]}
        entry_options = {
            "font": ('Segoe UI', 12), "bg": self.colors["input"],
            "fg": self.colors["input_text"], "relief": "flat", "bd": 0,
        }

        # 1. 編輯名稱
        tk.Label(edit_win, text="Name", **label_options).grid(row=0, column=0, sticky=tk.E, padx=(18, 10), pady=(18, 8))
        name_var = tk.StringVar(value=old_name)
        name_var.trace("w", lambda *args: self.character_limit(name_var))
        tk.Entry(edit_win, textvariable=name_var, **entry_options).grid(row=0, column=1, padx=(0, 18), ipady=5, pady=(18, 8), sticky="ew", columnspan=2)

        # 2. 編輯密碼
        tk.Label(edit_win, text="Password", **label_options).grid(row=1, column=0, sticky=tk.E, padx=(18, 10), pady=8)
        pass_var = tk.StringVar(value=current_password)
        pass_var.trace("w", lambda *args: self.character_limit(pass_var))
        pass_entry = tk.Entry(edit_win, textvariable=pass_var, show="*", **entry_options)
        pass_entry.grid(row=1, column=1, padx=(0, 8), ipady=5, pady=8, sticky="ew")

        # 顯示／隱藏與產生按鈕
        btn_box = tk.Frame(edit_win, bg=self.colors["background"])
        btn_box.grid(row=1, column=2, padx=(0, 18), pady=8)

        show_btn = tk.Button(
            btn_box, text="Show", width=5, cursor="hand2", bg=self.colors["surface_light"],
            fg=self.colors["text"], activebackground=self.colors["accent_dark"],
            activeforeground="white", relief="flat", bd=0,
            command=lambda: self.toggle_password_visibility(pass_entry, show_btn)
        )
        show_btn.pack(side="left", padx=(0, 4))

        gen_btn = tk.Button(
            btn_box, text="⚡ Gen", width=5, cursor="hand2", bg=self.colors["surface_light"],
            fg=self.colors["accent"], activebackground=self.colors["accent_dark"],
            activeforeground="white", relief="flat", bd=0,
            command=lambda: pass_var.set(generate_strong_password())
        )
        gen_btn.pack(side="left")

        # 3. 編輯備註
        tk.Label(edit_win, text="Notes", **label_options).grid(row=2, column=0, sticky=tk.N+tk.E, padx=(18, 10), pady=8)
        note_container = tk.Frame(edit_win, bg=self.colors["background"])
        note_container.grid(row=2, column=1, columnspan=2, padx=(0, 18), pady=8, sticky="ew")

        note_text = tk.Text(note_container, width=28, height=4, font=('Segoe UI', 11), relief="flat", bd=0, wrap="word")
        note_text.pack(side="left", fill="x", expand=True)
        note_text.insert("1.0", current_notes)
        scroll = tk.Scrollbar(note_container, command=note_text.yview)
        scroll.pack(side="right", fill="y")
        note_text.config(yscrollcommand=scroll.set)

        def save_edit():
            """儲存編輯內容並重新整理表格清單"""
            new_name = name_var.get().strip()
            new_pass = pass_var.get()
            new_notes = note_text.get("1.0", tk.END).strip()
            if not new_name or not new_pass or new_pass.isspace():
                messagebox.showwarning("Warning", "Name and Password cannot be empty")
                return
            try:
                db.updatePassword(self.user.get(), password_id, new_name, new_pass, new_notes)
            except ValueError as error:
                messagebox.showwarning("Invalid password", str(error))
                return
            except sqlite3.Error as error:
                messagebox.showerror("Database error", str(error))
                return
            edit_win.destroy()
            self.passwordTabler()

        # 儲存變更按鈕
        tk.Button(
            edit_win, text="Save Changes", width=20, height=2, cursor="hand2",
            font=('Segoe UI', 10, 'bold'), bg=self.colors["accent"], fg=self.colors["background"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            command=save_edit
        ).grid(row=3, column=1, columnspan=2, pady=(8, 18))

    def filterPasswords(self):
        """
        根據搜尋關鍵字即時過濾並刷新 Treeview 表格內容。
        支援對「名稱」與「備註」進行不分大小寫的子字串比對。
        """
        query = self.searchQuery.get().lower().strip()
        # 清空目前表格畫面
        self.passwordsList.delete(*self.passwordsList.get_children())
        for password_id, name, password, notes in self.tempList:
            notes_str = notes or ""
            # 若輸入了搜尋詞，檢查名稱或備註是否匹配
            if query and (query not in name.lower() and query not in notes_str.lower()):
                continue
            try:
                # 測試能否成功解密（清單上以 ******** 遮蔽保護）
                db.decryptPassword(password)
                masked_pass = "********"
            except (InvalidToken, UnicodeDecodeError, TypeError):
                masked_pass = "<unavailable>"
            # 插入 Treeview 列（僅顯示備註的第一行）
            self.passwordsList.insert(
                "", "end", iid=str(password_id), text=name,
                values=(masked_pass, notes_str.partition('\n')[0])
            )

    def passwordTabler(self):
        """從資料庫讀取該登入使用者的所有密碼並更新快取與清單"""
        try:
            self.tempList = db.readPasswords(self.user.get())
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return
        self.filterPasswords()

    def insertNewPassword(self):
        """新增一筆密碼到資料庫"""
        name = self.newNameList.get().strip()
        password = self.newPasswordList.get()
        if not name or not password or password.isspace():
            messagebox.showwarning("Warning!", "Name and Password cannot be empty")
            return

        try:
            db.insertPasswordData(
                self.user.get(), name, password,
                self.noteText.get("1.0", tk.END).strip()
            )
        except ValueError as error:
            messagebox.showwarning("Invalid password", str(error))
            return
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return

        # 清空表單欄位
        self.newNameList.set("")
        self.newPasswordList.set("")
        self.noteText.delete(1.0, tk.END)
        messagebox.showinfo("Success", "New password added successfully!")
        self.passwordTabler()

    def on_closing(self):
        """關閉視窗前的二次確認對話框"""
        if messagebox.askokcancel("Quit", "Do you want to quit?"):
            self.master.destroy()


# ==============================================================================
# 程式進入點 (Entry Point)
# ==============================================================================
if __name__ == "__main__":
    # 1. 確保資料庫與表格已建立
    db.createDB()
    # 2. 建立 Tkinter 根視窗
    root = tk.Tk()
    # 3. 啟動主應用程式
    app = MainApplication(root)
    # 4. 進入 Tkinter 事件監聽主迴圈
    root.mainloop()


