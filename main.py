import tkinter as tk
import sqlite3
from tkinter import ttk
from tkinter import messagebox
from cryptography.fernet import InvalidToken
import db


class MainApplication:

    def __init__(self, master):
        # 登入視窗 UI
        self.colors = {
            "background": "#0f172a",
            "surface": "#1e293b",
            "surface_light": "#334155",
            "text": "#f8fafc",
            "muted": "#94a3b8",
            "accent": "#38bdf8",
            "accent_dark": "#0284c7",
            "input": "#f8fafc",
            "input_text": "#0f172a",
        }
        self.large_font = ('Segoe UI', 18)
        self.small_font = ('Segoe UI', 10)
        self.user = tk.StringVar()
        self.password = tk.StringVar()

        self.master = master
        self.master.title("Password Storage")
        self.master.geometry("560x520")
        self.master.resizable(False, False)
        self.master.configure(bg=self.colors["background"])
        self.master.option_add("*Font", self.small_font)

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

        # 標題
        self.loginLabel = tk.Label(
            self.master, text="Password Storage", font=('Segoe UI', 26, 'bold'),
            bg=self.colors["background"], fg=self.colors["text"]
        )
        self.loginLabel.grid(row=0, column=0, columnspan=3, pady=(48, 8))
        self.loginSubtitle = tk.Label(
            self.master, text="Secure local vault", font=('Segoe UI', 11),
            bg=self.colors["background"], fg=self.colors["muted"]
        )
        self.loginSubtitle.grid(row=1, column=0, columnspan=3, pady=(0, 28))

        # 使用者名稱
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

        # 密碼（顯示為 ***）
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
        self.passwordEntry.bind("<Return>", lambda event: self.log_in())
        self.userEntry.bind("<Return>", lambda event: self.log_in())

        # 登入按鈕
        self.bottonLog = tk.Button(
            self.master, text="Sign in", width=34, height=2, cursor="hand2",
            font=('Segoe UI', 11, 'bold'), bg=self.colors["accent"],
            fg=self.colors["background"], activebackground=self.colors["accent_dark"],
            activeforeground="white", relief="flat", bd=0,
            command=lambda: self.log_in()
        )
        self.bottonLog.grid(row=6, column=0, columnspan=3, padx=88, pady=0, sticky=tk.E+tk.W)

        # 限制名稱／密碼輸入長度最多 40 字元
        self.user.trace("w", lambda *args: self.character_limit(self.user))
        self.password.trace("w", lambda *args: self.character_limit(self.password))

    def log_in(self):
        """驗證帳號，不存在則詢問是否自動建立"""
        try:
            value = db.loginUser(self.user.get(), self.password.get())
        except ValueError as error:
            messagebox.showwarning("Invalid login", str(error))
            return
        except sqlite3.Error as error:
            messagebox.showerror("Database error", str(error))
            return

        if value == "yes":
            self.password.set("")
            self.passwordStorageWindow()
        elif value == "no":
            messagebox.showwarning("Incorrect Password", "You typed a wrong password")
        elif value == "error":
            # 使用者不存在，詢問是否自動建檔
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
                self.password.set("")
                self.passwordStorageWindow()

    def passwordStorageWindow(self):
        """主儲存視窗：上方為新增區，下方為密碼列表"""
        self.newNameList = tk.StringVar()
        self.newPasswordList = tk.StringVar()

        # 隱藏登入視窗，開啟主視窗
        self.master.withdraw()
        self.passwordsScreen = tk.Toplevel(self.master)
        self.passwordsScreen.title("Your Passwords")
        self.passwordsScreen.configure(bg=self.colors["background"])
        self.passwordsScreen.resizable(False, False)
        self.frame1 = tk.Frame(self.passwordsScreen, bg=self.colors["surface"], padx=24, pady=20)  # 上方：新增密碼區
        self.frame1.pack(fill="x", padx=20, pady=(20, 10))
        self.frame2 = tk.Frame(self.passwordsScreen, bg=self.colors["background"], padx=20, pady=4)  # 下方：密碼列表
        self.frame2.pack(fill="both", expand=True)

        # === 新增密碼表單 ===
        self.addPasswordLabel = tk.Label(
            self.frame1, text="Add New Password", font=('Segoe UI', 18, 'bold'),
            bg=self.colors["surface"], fg=self.colors["text"]
        )
        self.addPasswordLabel.grid(row=0, column=1, sticky=tk.W+tk.E+tk.N+tk.S, pady=(0, 16))

        self.nameLabel = tk.Label(self.frame1, text="Name", font=self.small_font, bg=self.colors["surface"], fg=self.colors["muted"])
        self.nameLabel.grid(row=1, column=0, sticky=tk.E)

        self.nameEntry = tk.Entry(
            self.frame1, font=('Segoe UI', 12), textvariable=self.newNameList,
            bg=self.colors["input"], fg=self.colors["input_text"], relief="flat", bd=0,
        )
        self.nameEntry.grid(row=1, column=1, padx=(12, 0), ipady=5, sticky=tk.E+tk.W)
        self.nameEntry.config(justify="left")

        self.passwordLabel = tk.Label(self.frame1, text="Password", font=self.small_font, bg=self.colors["surface"], fg=self.colors["muted"])
        self.passwordLabel.grid(row=2, column=0, sticky=tk.E, pady=5)

        self.passwordEntry = tk.Entry(
            self.frame1, font=('Segoe UI', 12), textvariable=self.newPasswordList,
            bg=self.colors["input"], fg=self.colors["input_text"], relief="flat", bd=0,
        )
        self.passwordEntry.grid(row=2, column=1, padx=(12, 0), ipady=5, sticky=tk.E+tk.W)
        self.passwordEntry.config(justify="left")

        self.noteLabel = tk.Label(self.frame1, text="Notes", font=self.small_font, bg=self.colors["surface"], fg=self.colors["muted"])
        self.noteLabel.grid(row=3, column=0, sticky=tk.N+tk.E)

        self.noteText = tk.Text(self.frame1, width=28, height=3, font=('Segoe UI', 11), relief="flat", bd=0)
        self.noteText.grid(row=3, column=1, padx=(12, 0), pady=(0, 12), sticky=tk.E+tk.W)
        self.scrollVertNoteText = tk.Scrollbar(self.frame1, command=self.noteText.yview)
        self.scrollVertNoteText.grid(row=3, column=2, sticky="nsew")
        self.noteText.config(yscrollcommand=self.scrollVertNoteText.set)

        # 編輯／新增按鈕
        self.editPasswordButton = tk.Button(
            self.frame1, text="Edit Selected", width=18, height=2, cursor="hand2",
            font=('Segoe UI', 10, 'bold'), bg=self.colors["surface_light"], fg=self.colors["text"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            command=self.editPassword
        )
        self.editPasswordButton.grid(row=4, column=0, pady=(4, 0))

        self.savePasswordButton = tk.Button(
            self.frame1, text="Save New Password", width=20, height=2, cursor="hand2",
            font=('Segoe UI', 10, 'bold'), bg=self.colors["accent"], fg=self.colors["background"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            command=self.insertNewPassword
        )
        self.savePasswordButton.grid(row=4, column=1, pady=(4, 0))

        # === 密碼列表（TreeView）===
        tk.Label(
            self.frame2, text="Passwords List", font=('Segoe UI', 20, 'bold'),
            bg=self.colors["background"], fg=self.colors["text"]
        ).grid(row=0, columnspan=3, pady=(0, 10))

        self.cols = ('Password', 'Notes')

        self.passwordsList = ttk.Treeview(self.frame2, columns=self.cols, style="App.Treeview")
        self.passwordsList.grid(row=1, column=0, columnspan=2)
        self.scrollVertPasswordsList = tk.Scrollbar(self.frame2, command=self.passwordsList.yview)
        self.scrollVertPasswordsList.grid(row=1, column=3, sticky="nsew")
        self.passwordsList.config(yscrollcommand=self.scrollVertPasswordsList.set)

        # 設定三欄：Name（#0）、Password、Notes
        self.passwordsList.heading("#0", text="Name")
        self.passwordsList.column("#0", width=170)
        self.passwordsList.heading("Password", text="Password")
        self.passwordsList.column("Password", width=170)
        self.passwordsList.heading("Notes", text="Notes")
        self.passwordsList.column("Notes", width=300)
        self.passwordsList.grid(row=1, column=0, columnspan=2, pady=5, padx=5)

        # 滑鼠／鍵盤事件綁定
        self.passwordsList.bind("<Double-1>", self.readNotes)    # 雙擊看完整備註
        self.passwordsList.bind("<BackSpace>", self.deleterow)   # Backspace 刪除
        self.passwordsList.bind("<Delete>", self.deleterow)      # Delete 刪除

        # 新密碼名稱限制 40 字元
        self.newNameList.trace("w", lambda *args: self.character_limit(self.newNameList))
        self.newPasswordList.trace("w", lambda *args: self.character_limit(self.newPasswordList))

        # 關閉視窗時詢問是否退出
        self.passwordsScreen.protocol("WM_DELETE_WINDOW", self.on_closing)

        # 載入現有密碼
        self.passwordTabler()

    def character_limit(self, entry_text):
        """限制 StringVar 最長 40 字元"""
        value = entry_text.get()
        if len(value) > 40:
            entry_text.set(value[:40])

    def toggle_password_visibility(self, entry, button):
        if entry.cget("show") == "*":
            entry.config(show="")
            button.config(text="Hide")
        else:
            entry.config(show="*")
            button.config(text="Show")

    def readNotes(self, event):
        """雙擊密碼列時彈出視窗顯示完整備註"""
        selection = self.passwordsList.selection()
        if not selection:
            return
        password_id = int(selection[0])
        notes = db.readNotes(self.user.get(), password_id)

        if notes:
            notes_win = tk.Toplevel(self.passwordsScreen)
            notes_win.title("Notes")
            notes_win.configure(bg=self.colors["background"])
            notes_win.resizable(False, False)
            tk.Label(
                notes_win, text=notes[0][0], font=('Segoe UI', 12), width=42,
                justify="left", anchor="nw", wraplength=480,
                bg=self.colors["surface"], fg=self.colors["text"], padx=18, pady=18
            ).grid(row=0, padx=18, pady=18)

    def deleterow(self, event):
        """按 Backspace 或 Delete 刪除所選密碼"""
        row_selected = self.passwordsList.selection()
        if not row_selected:
            return
        password_id = int(row_selected[0])
        name = self.passwordsList.item(row_selected[0], "text")

        answer = messagebox.askquestion("Delete Password", "Are you sure you want to delete "+name+" password?")
        if answer == "yes":
            db.deletePassword(self.user.get(), password_id)
            self.passwordsList.delete(row_selected)

    def editPassword(self):
        """編輯所選密碼的名稱、密碼與備註"""
        selection = self.passwordsList.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select a password to edit")
            return
        # 從 TreeView 取得當前值
        password_id = int(selection[0])
        old_name = self.passwordsList.item(selection[0], "text")
        encrypted_password = db.readPassword(self.user.get(), password_id)
        if encrypted_password is None:
            messagebox.showerror("Password unavailable", "The selected password no longer exists.")
            return
        try:
            current_password = db.decryptPassword(encrypted_password)
        except (InvalidToken, UnicodeDecodeError):
            messagebox.showerror("Password unavailable", "The selected password cannot be decrypted.")
            return
        notes = db.readNotes(self.user.get(), password_id)
        current_notes = notes[0][0] if notes else ""

        # 開啟編輯視窗，預先填入當前資料
        edit_win = tk.Toplevel(self.passwordsScreen)
        edit_win.title("Edit Password")
        edit_win.configure(bg=self.colors["background"])
        edit_win.resizable(False, False)

        label_options = {"font": self.small_font, "bg": self.colors["background"], "fg": self.colors["muted"]}
        entry_options = {
            "font": ('Segoe UI', 12), "bg": self.colors["input"],
            "fg": self.colors["input_text"], "relief": "flat", "bd": 0,
        }
        tk.Label(edit_win, text="Name", **label_options).grid(row=0, column=0, sticky=tk.E, padx=(18, 10), pady=(18, 8))
        name_var = tk.StringVar(value=old_name)
        name_var.trace("w", lambda *args: self.character_limit(name_var))
        tk.Entry(edit_win, textvariable=name_var, **entry_options).grid(row=0, column=1, padx=(0, 18), ipady=5, pady=(18, 8))

        tk.Label(edit_win, text="Password", **label_options).grid(row=1, column=0, sticky=tk.E, padx=(18, 10), pady=8)
        pass_var = tk.StringVar(value=current_password)
        pass_var.trace("w", lambda *args: self.character_limit(pass_var))
        pass_entry = tk.Entry(edit_win, textvariable=pass_var, show="*", **entry_options)
        pass_entry.grid(row=1, column=1, padx=(0, 18), ipady=5, pady=8)
        show_btn = tk.Button(
            edit_win, text="Show", width=6, cursor="hand2", bg=self.colors["surface_light"],
            fg=self.colors["text"], activebackground=self.colors["accent_dark"],
            activeforeground="white", relief="flat", bd=0,
            command=lambda: self.toggle_password_visibility(pass_entry, show_btn)
        )
        show_btn.grid(row=1, column=2, padx=(2, 0))

        tk.Label(edit_win, text="Notes", **label_options).grid(row=2, column=0, sticky=tk.N+tk.E, padx=(18, 10), pady=8)
        note_text = tk.Text(edit_win, width=28, height=4, font=('Segoe UI', 11), relief="flat", bd=0)
        note_text.grid(row=2, column=1, padx=(0, 18), pady=8)
        note_text.insert("1.0", current_notes)
        scroll = tk.Scrollbar(edit_win, command=note_text.yview)
        scroll.grid(row=2, column=2, sticky="nsew")
        note_text.config(yscrollcommand=scroll.set)

        def save_edit():
            """儲存編輯內容並重新整理列表"""
            new_name = name_var.get()
            new_pass = pass_var.get()
            new_notes = note_text.get("1.0", tk.END)
            if new_pass.isspace() or new_pass == "" or new_name.isspace() or new_name == "":
                messagebox.showwarning("Warning", "Name and Password cannot be empty")
                return
            try:
                db.updatePassword(self.user.get(), password_id, new_name, new_pass, new_notes)
            except ValueError as error:
                messagebox.showwarning("Invalid password", str(error))
                return
            edit_win.destroy()
            # 重新載入列表
            self.passwordsList.delete(*self.passwordsList.get_children())
            self.passwordTabler()

        tk.Button(
            edit_win, text="Save Changes", width=20, height=2, cursor="hand2",
            font=('Segoe UI', 10, 'bold'), bg=self.colors["accent"], fg=self.colors["background"],
            activebackground=self.colors["accent_dark"], activeforeground="white", relief="flat", bd=0,
            command=save_edit
        ).grid(row=3, column=1, pady=(8, 18))

    def passwordTabler(self):
        """從資料庫讀取該使用者密碼並填入 TreeView"""
        self.tempList = db.readPasswords(self.user.get())

        for password_id, name, password, notes in self.tempList:
            # Keep passwords masked in the list; reveal them only in the edit dialog.
            try:
                db.decryptPassword(password)
                masked_pass = "********"
            except (InvalidToken, UnicodeDecodeError, TypeError):
                masked_pass = "<unavailable>"
            # Notes 只取第一行顯示
            notes = notes or ""
            self.passwordsList.insert(
                "", "end", iid=str(password_id), text=name,
                values=(masked_pass, notes.partition('\n')[0])
            )

    def insertNewPassword(self):
        """新增一組密碼到資料庫"""
        if self.newPasswordList.get().isspace() or self.newPasswordList.get() == "" or self.newNameList.get().isspace() or self.newNameList.get() == "":
            messagebox.showwarning("Warning!", "Name and Password cannot be empty")
        else:
            try:
                db.insertPasswordData(
                    self.user.get(), self.newNameList.get(), self.newPasswordList.get(),
                    self.noteText.get("1.0", tk.END)
                )
            except ValueError as error:
                messagebox.showwarning("Invalid password", str(error))
                return
            # 清空輸入欄
            self.newNameList.set("")
            self.newPasswordList.set("")
            self.noteText.delete(1.0, tk.END)
            messagebox.showinfo("Congratulations!", "New password added successfully!")
            # 重新整理列表
            self.passwordsList.delete(*self.passwordsList.get_children())
            self.passwordTabler()

    def on_closing(self):
        """關閉視窗前確認"""
        if messagebox.askokcancel("Quit", "Do you want to quit?"):
            self.master.destroy()


if __name__ == "__main__":
    db.createDB()           # 確保資料表存在
    root = tk.Tk()
    app = MainApplication(root)
    root.mainloop()
