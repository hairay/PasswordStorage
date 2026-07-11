import sqlite3
from cryptography.fernet import Fernet

# 硬編碼的 Fernet 金鑰 — 切勿提交到公開倉庫
cipher_suite = Fernet(key)


def conectionDB(func):
    """裝飾器：自動開啟／提交／關閉資料庫連線"""
    def wrapper(*args, **kwargs):
        global myConection
        global myCursor
        # 每次呼叫都建立新連線，SQLite 檔案產生在當前工作目錄
        myConection = sqlite3.connect("PasswordsDB")
        myCursor = myConection.cursor()

        result = func(*args, **kwargs)

        myConection.commit()
        myConection.close()

        return result
    return wrapper


@conectionDB
def createDB():
    """若資料庫不存在則建立 USERS 與 PASSWORDS_DATA 兩張表"""
    try:
        # 使用者登入資訊
        myCursor.execute('''
            CREATE TABLE USERS (
            USER VARCHAR(50) UNIQUE,
            PASSWORD VARCHAR(50))
            ''')

        # 密碼儲存區（使用者、名稱、加密後的密碼、備註）
        myCursor.execute('''
            CREATE TABLE PASSWORDS_DATA (
            USER VARCHAR(50),
            NAME VARCHAR (50),
            PASSWORD VARCHAR(50),
            NOTES VARCHAR(200))
            ''')

    # 資料表已存在則忽略
    except sqlite3.OperationalError:
        pass


@conectionDB
def loginUser(user, password):
    """驗證登入
        @Return: "yes" 密碼正確, "no" 密碼錯誤, "error" 使用者不存在"""
    # 注意：此處使用 f-string 拼接，有 SQL injection 風險
    myCursor.execute("SELECT PASSWORD FROM USERS WHERE USER='"+user+"'")
    passwordDB = myCursor.fetchall()

    try:
        # 解密後比對明文密碼
        passwordDB = cipher_suite.decrypt(passwordDB[0][0])
        passwordDB = passwordDB.decode("utf-8")
        if passwordDB == password:
            return "yes"
        else:
            return "no"

    # IndexError 代表查無此使用者
    except IndexError:
        return "error"


@conectionDB
def createUser(user, password):
    """新增使用者（密碼加密後存入）"""
    password = cipher_suite.encrypt(bytes(password, encoding='utf-8'))
    data = (user, password)
    myCursor.execute("INSERT INTO USERS VALUES(?,?)", data)


@conectionDB
def insertPasswordData(user, name, password, notes):
    """儲存一組新密碼（名稱、加密後的密碼、備註）"""
    password = cipher_suite.encrypt(bytes(password, encoding='utf-8'))
    data = (user, name, password, notes)
    myCursor.execute("INSERT INTO PASSWORDS_DATA VALUES(?,?,?,?)", data)


@conectionDB
def readPasswords(user):
    """讀取該使用者的所有密碼
        @return: list of (name, encrypted_password, notes)"""
    # 注意：此處使用 f-string 拼接，有 SQL injection 風險
    myCursor.execute("SELECT NAME,PASSWORD,NOTES FROM PASSWORDS_DATA WHERE USER='"+user+"'")
    passwords = myCursor.fetchall()
    return passwords


@conectionDB
def deletePassword(user, name):
    """刪除指定使用者的某一組密碼"""
    # 注意：此處使用 f-string 拼接，有 SQL injection 風險
    myCursor.execute("DELETE FROM PASSWORDS_DATA WHERE USER='"+user+"' AND NAME='"+name+"'")


@conectionDB
def readNotes(user, name):
    """讀取某一組密碼的完整備註"""
    # 注意：此處使用 f-string 拼接，有 SQL injection 風險
    myCursor.execute("SELECT NOTES FROM PASSWORDS_DATA WHERE USER='"+user+"' AND NAME='"+name+"'")
    notes = myCursor.fetchall()

    return notes


@conectionDB
def updatePassword(user, old_name, new_name, new_password, new_notes):
    """更新密紀錄（允許改名、改密碼、改備註）"""
    new_password = cipher_suite.encrypt(bytes(new_password, encoding='utf-8'))
    myCursor.execute("UPDATE PASSWORDS_DATA SET NAME=?, PASSWORD=?, NOTES=? WHERE USER=? AND NAME=?", (new_name, new_password, new_notes, user, old_name))
