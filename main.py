import tkinter as tk
from tkinter import ttk
from tkinter import messagebox
import db


class MainApplication:

    def __init__(self, master):
        # 登入視窗 UI
        self.large_font = ('Verdana', 25)
        self.small_font = ('Verdana', 10)
        self.user = tk.StringVar()
        self.password = tk.StringVar()

        self.master = master
        self.master.title("Password Storage")
        self.master.resizable(False, False)

        # 標題
        self.loginLabel = tk.Label(self.master, text="**Login**", width=3, height=2, font=self.large_font)
        self.loginLabel.grid(row=0, column=1, sticky=tk.W+tk.E+tk.N+tk.S , padx=10, pady=5)

        # 使用者名稱
        self.userLabel = tk.Label(self.master, text="User:", width=3, height=3, font=self.large_font)
        self.userLabel.grid(row=1, column=1, sticky=tk.W+tk.E+tk.N+tk.S, padx=10, pady=5)

        self.userEntry = tk.Entry(self.master, textvariable=self.user, font=self.large_font)
        self.userEntry.grid(row=2, column=0, padx=10, pady=5, columnspan=3)
        self.userEntry.config(fg="black", justify="left")

        # 密碼（顯示為 ***）
        self.passwordLabel = tk.Label(self.master, text="Password:", width=3, height=3, font=self.large_font)
        self.passwordLabel.grid(row=3, column=1, sticky=tk.W+tk.E+tk.N+tk.S, padx=10, pady=5)

        self.passwordEntry = tk.Entry(self.master, textvariable=self.password, font=self.large_font)
        self.passwordEntry.grid(row=4, column=0, padx=10, pady=5, columnspan=3)
        self.passwordEntry.config(show="*", justify="left")
        self.passwordEntry.bind("<Return>", lambda event: self.log_in())
        self.userEntry.bind("<Return>", lambda event: self.log_in())

        # 登入按鈕
        self.bottonLog = tk.Button(self.master, text="Entrar", width=40, height=3, cursor="hand2", font=self.small_font, command=lambda:self.log_in())
        self.bottonLog.grid(row=5, column=1, padx=10, pady=11)

        # 限制名稱／密碼輸入長度最多 40 字元
        self.user.trace("w", lambda *args: self.character_limit(self.user))
        self.password.trace("w", lambda *args: self.character_limit(self.password))

    def log_in(self):
        """驗證帳號，不存在則詢問是否自動建立"""

        value = db.loginUser(self.user.get(), self.password.get())
        if value == "yes":
            self.password.set("")
            self.passwordStorageWindow()
        elif value == "no":
            messagebox.showwarning("Incorrect Password", "You typed a wrong password")
        elif value == "error":
            # 使用者不存在，詢問是否自動建檔
            answer = messagebox.askquestion("Unregistered User", "Do you want to create a new one?")
            if answer == "yes":
                db.createUser(self.user.get(), self.password.get())
                self.password.set("")
                self.passwordStorageWindow()

    def passwordStorageWindow(self):
        """主儲存視窗：上方為新增區，下方為密碼列表"""
        self.newNameList = tk.StringVar()
        self.newPasswordList = tk.StringVar()

        # 隱藏登入視窗，開啟主視窗
        self.master.withdraw()
        self.passwordsScreen = tk.Toplevel(self.master)
        self.passwordsScreen.resizable(False, False)
        self.frame1 = tk.Frame(self.passwordsScreen)  # 上方：新增密碼區
        self.frame1.pack()
        self.frame2 = tk.Frame(self.passwordsScreen)  # 下方：密碼列表
        self.frame2.pack()

        # === 新增密碼表單 ===
        self.addPasswordLabel = tk.Label(self.frame1, text="Add New Password", font=self.large_font)
        self.addPasswordLabel.grid(row=0, column=1, sticky=tk.W+tk.E+tk.N+tk.S)

        self.nameLabel = tk.Label(self.frame1, text="Name:", font=self.large_font)
        self.nameLabel.grid(row=1, column=0, sticky=tk.E)

        self.nameEntry = tk.Entry(self.frame1, font=self.large_font, textvariable=self.newNameList)
        self.nameEntry.grid(row=1, column=1)
        self.nameEntry.config(fg="black", justify="left")

        self.passwordLabel = tk.Label(self.frame1, text="Password:", font=self.large_font)
        self.passwordLabel.grid(row=2, column=0, sticky=tk.E, pady=5)

        self.passwordEntry = tk.Entry(self.frame1, font=self.large_font, textvariable=self.newPasswordList)
        self.passwordEntry.grid(row=2, column=1)
        self.passwordEntry.config(fg="black", justify="left")

        self.noteLabel = tk.Label(self.frame1, text="Notes:", font=self.large_font)
        self.noteLabel.grid(row=3, column=0, sticky=tk.N+tk.E)

        self.noteText = tk.Text(self.frame1,width=20,height=3, font=self.large_font)
        self.noteText.grid(row=3, column=1)
        self.scrollVertNoteText = tk.Scrollbar(self.frame1, command=self.noteText.yview)
        self.scrollVertNoteText.grid(row=3, column=2, sticky="nsew")
        self.noteText.config(yscrollcommand=self.scrollVertNoteText.set)

        # 編輯／新增按鈕
        self.editPasswordButton = tk.Button(self.frame1, text="Edit Selected", width=20, height=3, cursor="hand2", font=('Arial', 13), command=self.editPassword)
        self.editPasswordButton.grid(row=4, column=0)

        self.savePasswordButton = tk.Button(self.frame1, text="Save New Password", width=20, height=3, cursor="hand2", font=('Arial', 13), command=self.insertNewPassword)
        self.savePasswordButton.grid(row=4, column=1)

        # === 密碼列表（TreeView）===
        tk.Label(self.frame2, text="Passwords List", font=("Arial", 30)).grid(row=0, columnspan=3)

        self.cols = ('Password', 'Notes')

        self.style = ttk.Style()
        self.style.configure("mystyle.Treeview.Heading", font=('Calibri', 13, 'bold'))

        self.passwordsList = ttk.Treeview(self.frame2, columns=self.cols, style="mystyle.Treeview")
        self.passwordsList.grid(row=1, column=0, columnspan=2)
        self.scrollVertPasswordsList = tk.Scrollbar(self.frame2, command=self.passwordsList.yview)
        self.scrollVertPasswordsList.grid(row=1, column=3, sticky="nsew")
        self.passwordsList.config(yscrollcommand=self.scrollVertPasswordsList.set)

        # 設定三欄：Name（#0）、Password、Notes
        self.passwordsList.heading("#0", text="Name")
        self.passwordsList.column("#0", width=150)
        self.passwordsList.heading("Password", text="Password")
        self.passwordsList.column("Password", width=150)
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
        name = self.passwordsList.item(self.passwordsList.selection(), "text")
        notes = db.readNotes(self.user.get(), name)

        if notes:
            notes_win = tk.Toplevel(self.passwordsScreen)
            notes_win.title("Notes")
            notes_win.resizable(False, False)
            tk.Label(notes_win, text=notes[0][0], font=("Arial", 30)).grid(row=0, columnspan=3)

    def deleterow(self, event):
        """按 Backspace 或 Delete 刪除所選密碼"""
        name = self.passwordsList.item(self.passwordsList.selection(), "text")
        row_selected = self.passwordsList.selection()

        answer = messagebox.askquestion("Delete Password", "Are you sure you want to delete "+name+" password?")
        if answer == "yes":
            db.deletePassword(self.user.get(), name)
            self.passwordsList.delete(row_selected)

    def editPassword(self):
        """編輯所選密碼的名稱、密碼與備註"""
        selection = self.passwordsList.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select a password to edit")
            return
        # 從 TreeView 取得當前值
        old_name = self.passwordsList.item(selection, "text")
        current_password = self.passwordsList.item(selection, "values")[0]
        notes = db.readNotes(self.user.get(), old_name)
        current_notes = notes[0][0] if notes else ""

        # 開啟編輯視窗，預先填入當前資料
        edit_win = tk.Toplevel(self.passwordsScreen)
        edit_win.title("Edit Password")
        edit_win.resizable(False, False)

        tk.Label(edit_win, text="Name:", font=self.large_font).grid(row=0, column=0, sticky=tk.E)
        name_var = tk.StringVar(value=old_name)
        name_var.trace("w", lambda *args: self.character_limit(name_var))
        tk.Entry(edit_win, font=self.large_font, textvariable=name_var).grid(row=0, column=1)

        tk.Label(edit_win, text="Password:", font=self.large_font).grid(row=1, column=0, sticky=tk.E, pady=5)
        pass_var = tk.StringVar(value=current_password)
        pass_var.trace("w", lambda *args: self.character_limit(pass_var))
        pass_entry = tk.Entry(edit_win, font=self.large_font, textvariable=pass_var, show="*")
        pass_entry.grid(row=1, column=1)
        show_btn = tk.Button(edit_win, text="Show", width=6, cursor="hand2", command=lambda: self.toggle_password_visibility(pass_entry, show_btn))
        show_btn.grid(row=1, column=2, padx=(2, 0))

        tk.Label(edit_win, text="Notes:", font=self.large_font).grid(row=2, column=0, sticky=tk.N+tk.E)
        note_text = tk.Text(edit_win, width=20, height=3, font=self.large_font)
        note_text.grid(row=2, column=1)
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
            db.updatePassword(self.user.get(), old_name, new_name, new_pass, new_notes)
            edit_win.destroy()
            # 重新載入列表
            self.passwordsList.delete(*self.passwordsList.get_children())
            self.passwordTabler()

        tk.Button(edit_win, text="Save", width=20, height=2, cursor="hand2", font=('Arial', 13), command=save_edit).grid(row=3, column=1)

    def passwordTabler(self):
        """從資料庫讀取該使用者密碼並填入 TreeView"""
        self.tempList = db.readPasswords(self.user.get())

        for i, (name, password, notes) in enumerate(self.tempList, start=1):
            # 解密後顯示明文密碼
            try:
                decoded_pass = db.cipher_suite.decrypt(password)
                decoded_pass = decoded_pass.decode("utf-8")
            except Exception:
                decoded_pass = "<decrypt error>"
            # Notes 只取第一行顯示
            self.passwordsList.insert("", "end", text=name, values=(decoded_pass, notes.partition('\n')[0]))

    def insertNewPassword(self):
        """新增一組密碼到資料庫"""
        if self.newPasswordList.get().isspace() or self.newPasswordList.get() == "" or self.newNameList.get().isspace() or self.newNameList.get() == "":
            messagebox.showwarning("Warning!", "Name and Password cannot be empty")
        else:
            db.insertPasswordData(self.user.get(), self.newNameList.get(), self.newPasswordList.get(), self.noteText.get("1.0", tk.END))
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
            root.destroy()


if __name__ == "__main__":
    db.createDB()           # 確保資料表存在
    root = tk.Tk()
    app = MainApplication(root)
    root.mainloop()
