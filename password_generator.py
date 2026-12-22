# ==============================================================================
# 模組名稱：password_generator.py
# 功能描述：提供密碼學安全的隨機強密碼產生器，供桌面版（main.py）與網頁版（server.py）共用。
# 核心技術：使用 secrets 模組進行密碼學安全的隨機選取，確保產出的密碼
#           同時包含大小寫字母、數字與特殊符號。
# ==============================================================================

import secrets
import string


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
