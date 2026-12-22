"use strict";
/* ==============================================================================
   模組名稱：app.js
   功能描述：Password Storage 網頁版前端邏輯（純 JavaScript，無任何框架）。
   部署模式：前端可部署於 GitHub Pages（github.io 子路徑），以相對路徑載入
   資源，並跨站呼叫本機 Flask API（Bearer token 認證）。
   安全設計（關鍵）：
     1. 所有使用者資料（名稱、備註、密碼）一律以 createElement + textContent
        渲染，絕不串接 innerHTML / insertAdjacentHTML，避免 XSS。
     2. API 呼叫統一經由 apiFetch：附帶 Content-Type: application/json 與
        X-Requested-With 標頭（後端 CSRF 縱深防禦所需），並在已登入時附帶
        Authorization: Bearer 標頭。token 存於 localStorage（24 小時過期、
        登出即刪、無伺服器端撤銷——無狀態 token 的已知取捨）。
     3. 明文密碼只在 Reveal / 複製時短暫存在：顯示 20 秒後自動回遮蔽、
        剪貼簿內容 30 秒後 best-effort 清空。
   ============================================================================== */

// ---------- 全域狀態 ----------
let currentUser = null;          // 目前登入的使用者名稱
let entries = [];                // 保險庫密碼資料快取（與後端清單同步）
let editingEntry = null;         // 目前正在編輯的資料
const revealTimers = new Map();  // 每列明文顯示倒數（20 秒後自動回遮蔽）
let clipboardTimer = null;       // 剪貼簿自動清除倒數（30 秒）
let vaultMessageTimer = null;    // 保險庫訊息自動隱藏倒數

// ---------- DOM / API 工具 ----------
function $(id) {
  return document.getElementById(id);
}

// ---------- Token 與 API 基底 ----------
const TOKEN_STORAGE_KEY = "password_storage_token"; // localStorage 中保存 Bearer token 的 key

function getStoredToken() {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch (storageError) {
    return null; // localStorage 不可用（如某些隱私模式）時視同未登入
  }
}

function storeToken(token) {
  try {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch (storageError) {
    // 儲存失敗時忽略：本次登入仍可用，重新載入頁面需重新登入
  }
}

function clearStoredToken() {
  try {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch (storageError) {
    // 移除失敗時忽略
  }
}

/**
 * 解析 API 基底網址（供 apiFetch 統一使用）：
 * 1. APP_CONFIG.apiBaseUrl 非空 → 直接使用（明確覆寫）
 * 2. 本機（127.0.0.1 / localhost）→ 同源（基底為空字串）
 * 3. 其他（如 github.io）→ 預設本機 API http://127.0.0.1:5000
 */
function resolveApiBase() {
  if (typeof APP_CONFIG !== "undefined" && APP_CONFIG && APP_CONFIG.apiBaseUrl) {
    return APP_CONFIG.apiBaseUrl;
  }
  const host = location.hostname;
  if (host === "127.0.0.1" || host === "localhost") {
    return "";
  }
  return "http://127.0.0.1:5000";
}

/**
 * 統一的 API 呼叫包裝函式：
 * - 依 resolveApiBase() 組出完整 API 網址（本機同源或跨源呼叫本機 API）
 * - 一律附帶 Content-Type: application/json 與 X-Requested-With 標頭
 * - localStorage 有 token 時附帶 Authorization: Bearer 標頭
 *   （login/register/generate 不需要，但附帶無害；session 端點需要）
 * - 回傳 { status, data }；網路錯誤時 status 為 0
 */
async function apiFetch(url, options = {}) {
  const headers = Object.assign(
    { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
    options.headers || {}
  );
  const token = getStoredToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  try {
    const response = await fetch(resolveApiBase() + url, Object.assign({}, options, { headers: headers }));
    let data = null;
    try {
      data = await response.json();
    } catch (parseError) {
      data = null; // 回應非 JSON 時忽略內容
    }
    return { status: response.status, data: data };
  } catch (networkError) {
    return { status: 0, data: null };
  }
}

/** 防禦性關閉彈窗：確認處於開啟狀態才呼叫 close() */
function closeDialogIfOpen(id) {
  const dialog = $(id);
  if (dialog && dialog.open) {
    dialog.close();
  }
}

/** 收到 401 代表 token 已失效／過期：刪除 token、關閉彈窗、切回登入畫面並提示 */
function handleAuthLoss(result) {
  if (result.status === 401) {
    clearStoredToken();
    closeDialogIfOpen("edit-dialog");
    closeDialogIfOpen("notes-dialog");
    editingEntry = null;
    showLoginView();
    showLoginMessage("Session expired, please sign in again");
    return true;
  }
  return false;
}

function showLoginMessage(text) {
  $("login-message").textContent = text;
}

function showVaultMessage(text) {
  $("vault-message").textContent = text;
  if (vaultMessageTimer) {
    clearTimeout(vaultMessageTimer);
  }
  vaultMessageTimer = setTimeout(() => { $("vault-message").textContent = ""; }, 5000);
}

// ---------- 檢視切換 ----------
function showLoginView() {
  currentUser = null;
  entries = [];
  editingEntry = null;
  clearRevealTimers();
  $("vault-view").hidden = true;
  $("login-view").hidden = false;
  $("login-password").value = "";
  showLoginMessage("");
}

function showVaultView() {
  $("login-view").hidden = true;
  $("vault-view").hidden = false;
  $("current-user").textContent = currentUser || "";
}

/** 清除所有明文顯示倒數計時器（重新渲染清單時呼叫） */
function clearRevealTimers() {
  for (const timer of revealTimers.values()) {
    clearTimeout(timer);
  }
  revealTimers.clear();
}

// ---------- 登入 / 註冊 / 登出 ----------
async function handleLogin(event) {
  event.preventDefault();
  // 帳號去除前後空白（貼上/瀏覽器自動填入常夾帶空白；密碼不 trim——密碼可能合法含空白）
  const username = $("login-username").value.trim();
  const password = $("login-password").value;
  showLoginMessage("");

  const result = await apiFetch("/api/login", {
    method: "POST",
    body: JSON.stringify({ username: username, password: password }),
  });

  if (result.status === 200 && result.data && result.data.token) {
    // 登入成功：保存 Bearer token（24 小時過期），使用者名稱以伺服器回傳為準
    storeToken(result.data.token);
    currentUser = result.data.username || username;
    $("login-password").value = "";
    showVaultView();
    // 過渡訊息：確認登入成功（5 秒後自動消失；init 自動登入不顯示，避免每次開頁面都跳）
    showVaultMessage(`Signed in as ${currentUser}`);
    await loadEntries();
    return;
  }
  if (result.status === 404) {
    // 查無此帳號：先顯示明確訊息（單引號內為實際送出的帳號字串，
    // 讓大小寫不符/隱藏空白等問題當場現形），再比照桌面版詢問是否建立新帳號；
    // 使用者按「取消」後訊息保留在登入頁
    showLoginMessage(`Account '${username}' was not found. Usernames are case-sensitive.`);
    if (confirm("Do you want to create a new one?")) {
      await registerAndEnter(username, password);
    }
    return;
  }
  if (result.status === 401) {
    showLoginMessage("You typed a wrong password");
    return;
  }
  if (result.status === 429) {
    showLoginMessage("Too many failed attempts. Please try again later.");
    return;
  }
  showLoginMessage((result.data && result.data.error) || "Login failed. Is the server running?");
}

/** 註冊新帳號並直接進入保險庫（與桌面版行為一致） */
async function registerAndEnter(username, password) {
  const result = await apiFetch("/api/register", {
    method: "POST",
    body: JSON.stringify({ username: username, password: password }),
  });

  if (result.status === 201 && result.data && result.data.token) {
    // 註冊成功（自動登入）：保存 Bearer token
    storeToken(result.data.token);
    currentUser = result.data.username || username;
    $("login-password").value = "";
    showVaultView();
    // 過渡訊息：確認帳號建立並登入成功（5 秒後自動消失）
    showVaultMessage(`Signed in as ${currentUser}`);
    await loadEntries();
    return;
  }
  if (result.status === 409) {
    showLoginMessage("This username is already in use.");
    return;
  }
  if (result.status === 429) {
    showLoginMessage("Too many failed attempts. Please try again later.");
    return;
  }
  showLoginMessage((result.data && result.data.error) || "Registration failed.");
}

/**
 * 登出：純前端刪除 token 即可（無狀態 token，伺服器不保存登入狀態，
 * 已無 /api/logout 端點）。
 */
function handleLogout() {
  clearStoredToken();
  showLoginView();
}

// ---------- 保險庫：資料載入與渲染 ----------
async function loadEntries() {
  const result = await apiFetch("/api/passwords");
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status !== 200 || !Array.isArray(result.data)) {
    showVaultMessage("Failed to load passwords. Is the server running?");
    return;
  }
  entries = result.data;
  renderTable();
}

/** 依搜尋關鍵字（不分大小寫，比對 name/notes）過濾並渲染表格 */
function renderTable() {
  clearRevealTimers();
  const query = $("search-input").value.toLowerCase().trim();
  const tbody = $("password-tbody");
  tbody.textContent = ""; // 安全：清空子節點，不使用 innerHTML

  let shown = 0;
  for (const entry of entries) {
    const notesText = entry.notes || "";
    if (query && !entry.name.toLowerCase().includes(query) && !notesText.toLowerCase().includes(query)) {
      continue;
    }
    tbody.appendChild(buildRow(entry));
    shown += 1;
  }

  if (shown === 0) {
    const row = document.createElement("tr");
    row.className = "empty-row";
    const cell = document.createElement("td");
    cell.colSpan = 4;
    cell.textContent = query ? "No passwords match your search." : "No passwords stored yet.";
    row.appendChild(cell);
    tbody.appendChild(row);
  }
}

/** 建立單一資料列（全程 createElement + textContent，防 XSS） */
function buildRow(entry) {
  const row = document.createElement("tr");

  // Name 欄（單行顯示、超長截斷；完整內容可由編輯彈窗查看）
  const nameCell = document.createElement("td");
  nameCell.className = "cell-name";
  nameCell.textContent = entry.name;
  row.appendChild(nameCell);

  // Password 欄（後端已遮蔽為 ******** 或 <unavailable>）
  const passwordCell = document.createElement("td");
  passwordCell.textContent = entry.password;
  row.appendChild(passwordCell);

  // Notes 欄（只顯示第一行、超長截斷，與桌面版一致；完整內容由雙擊備註彈窗查看）
  const notesCell = document.createElement("td");
  notesCell.className = "cell-notes";
  notesCell.textContent = (entry.notes || "").split("\n")[0];
  row.appendChild(notesCell);

  // 操作欄（緊湊圖示按鈕；title 與 aria-label 提供游標提示與無障礙支援）
  const actionsCell = document.createElement("td");
  actionsCell.className = "actions-cell";
  actionsCell.appendChild(actionButton("👁", () => revealPassword(entry, passwordCell), "Reveal password"));
  actionsCell.appendChild(actionButton("🔑", () => copyPassword(entry), "Copy password"));
  actionsCell.appendChild(actionButton("🏷", () => copyName(entry), "Copy name"));
  actionsCell.appendChild(actionButton("✏️", () => openEditDialog(entry), "Edit"));
  const deleteButton = actionButton("🗑", () => deleteEntry(entry), "Delete");
  deleteButton.className = "danger";
  actionsCell.appendChild(deleteButton);
  const wrapperCell = document.createElement("td");
  wrapperCell.appendChild(actionsCell);
  row.appendChild(wrapperCell);

  // 雙擊列：顯示完整備註（點在按鈕上時不觸發）
  row.addEventListener("dblclick", (event) => {
    if (event.target.closest("button")) {
      return;
    }
    openNotesDialog(entry);
  });

  return row;
}

/** 建立操作按鈕（緊湊圖示；title 同時作為 aria-label，提供無障礙與游標提示） */
function actionButton(icon, onClick, title) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = icon;
  button.title = title;
  button.setAttribute("aria-label", title);
  button.addEventListener("click", onClick);
  return button;
}

// ---------- 新增密碼 ----------
async function handleAdd(event) {
  event.preventDefault();
  const name = $("add-name").value.trim();
  const password = $("add-password").value;
  const notes = $("add-notes").value;

  if (!name || !password || !password.trim()) {
    showVaultMessage("Name and Password cannot be empty");
    return;
  }

  const result = await apiFetch("/api/passwords", {
    method: "POST",
    body: JSON.stringify({ name: name, password: password, notes: notes }),
  });
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status === 201) {
    // 成功後清空表單並刷新列表（密碼欄一併重置回遮蔽狀態）
    $("add-name").value = "";
    $("add-password").value = "";
    $("add-notes").value = "";
    resetPasswordVisibility("add-password", "add-toggle");
    showVaultMessage("New password added successfully!");
    await loadEntries();
    return;
  }
  showVaultMessage((result.data && result.data.error) || "Failed to add password.");
}

// ---------- 強密碼產生 ----------
async function generateInto(input) {
  const result = await apiFetch("/api/generate?length=16");
  if (result.status === 200 && result.data && result.data.password) {
    input.value = result.data.password;
  } else {
    showVaultMessage((result.data && result.data.error) || "Failed to generate password.");
  }
}

// ---------- 顯示／複製密碼 ----------
/** Reveal：呼叫 reveal API 顯示明文，20 秒後自動回遮蔽 */
async function revealPassword(entry, passwordCell) {
  const result = await apiFetch(`/api/passwords/${entry.id}/reveal`);
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status === 404) {
    showVaultMessage("The selected password no longer exists.");
    await loadEntries();
    return;
  }
  if (result.status !== 200 || !result.data || typeof result.data.password !== "string") {
    showVaultMessage("The selected password cannot be decrypted.");
    return;
  }

  passwordCell.textContent = result.data.password;
  const existingTimer = revealTimers.get(entry.id);
  if (existingTimer) {
    clearTimeout(existingTimer);
  }
  // 20 秒後自動回復遮蔽字串
  revealTimers.set(entry.id, setTimeout(() => {
    passwordCell.textContent = entry.password;
    revealTimers.delete(entry.id);
  }, 20000));
}

/** 複製密碼：先 reveal 再寫入剪貼簿，30 秒後 best-effort 清空剪貼簿 */
async function copyPassword(entry) {
  const result = await apiFetch(`/api/passwords/${entry.id}/reveal`);
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status === 404) {
    showVaultMessage("The selected password no longer exists.");
    await loadEntries();
    return;
  }
  if (result.status !== 200 || !result.data || typeof result.data.password !== "string") {
    showVaultMessage("The selected password cannot be decrypted.");
    return;
  }

  try {
    await navigator.clipboard.writeText(result.data.password);
    showVaultMessage("Password copied to clipboard! (It will be cleared in 30 seconds)");
  } catch (clipboardError) {
    showVaultMessage("Clipboard access was denied by the browser.");
    return;
  }

  // 30 秒後 best-effort 清空剪貼簿：僅當剪貼簿內容仍是此密碼才清空，
  // 避免吞掉使用者後續複製的其他資料（與桌面版 _auto_clear 語意一致）
  if (clipboardTimer) {
    clearTimeout(clipboardTimer);
  }
  const targetPassword = result.data.password;
  clipboardTimer = setTimeout(async () => {
    try {
      const currentContent = await navigator.clipboard.readText();
      if (currentContent === targetPassword) {
        await navigator.clipboard.writeText("");
      }
    } catch (clearError) {
      // 讀取剪貼簿失敗或無權限時靜默放棄清空動作
    }
  }, 30000);
}

/** 複製名稱 */
async function copyName(entry) {
  try {
    await navigator.clipboard.writeText(entry.name);
    showVaultMessage(`Name '${entry.name}' copied to clipboard!`);
  } catch (clipboardError) {
    showVaultMessage("Clipboard access was denied by the browser.");
  }
}

// ---------- 編輯密碼 ----------
/** 開啟編輯彈窗：先取回明文密碼填入（比照桌面版編輯流程） */
async function openEditDialog(entry) {
  editingEntry = entry;
  $("edit-name").value = entry.name;
  $("edit-notes").value = entry.notes || "";
  $("edit-password").value = "";
  $("edit-password").type = "password";
  $("edit-toggle").textContent = "Show";

  const result = await apiFetch(`/api/passwords/${entry.id}/reveal`);
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status === 404) {
    showVaultMessage("The selected password no longer exists.");
    await loadEntries();
    return;
  }
  if (result.status !== 200 || !result.data || typeof result.data.password !== "string") {
    showVaultMessage("The selected password cannot be decrypted.");
    return;
  }
  $("edit-password").value = result.data.password;
  $("edit-dialog").showModal();
}

/** 切換密碼輸入框的顯示／隱藏（新增表單與編輯彈窗共用） */
function togglePasswordVisibility(inputId, buttonId) {
  const input = $(inputId);
  const button = $(buttonId);
  if (input.type === "password") {
    input.type = "text";
    button.textContent = "Hide";
  } else {
    input.type = "password";
    button.textContent = "Show";
  }
}

/** 將密碼輸入框重置回遮蔽狀態（新增表單送出後呼叫） */
function resetPasswordVisibility(inputId, buttonId) {
  $(inputId).type = "password";
  $(buttonId).textContent = "Show";
}

/** 儲存編輯內容（PUT）並刷新列表 */
async function handleEditSave(event) {
  event.preventDefault();
  if (!editingEntry) {
    return;
  }
  const name = $("edit-name").value.trim();
  const password = $("edit-password").value;
  const notes = $("edit-notes").value;

  if (!name || !password || !password.trim()) {
    showVaultMessage("Name and Password cannot be empty");
    return;
  }

  const result = await apiFetch(`/api/passwords/${editingEntry.id}`, {
    method: "PUT",
    body: JSON.stringify({ name: name, password: password, notes: notes }),
  });
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status === 200) {
    $("edit-dialog").close();
    editingEntry = null;
    showVaultMessage("Password updated successfully!");
    await loadEntries();
    return;
  }
  if (result.status === 404) {
    $("edit-dialog").close();
    editingEntry = null;
    showVaultMessage("The selected password no longer exists.");
    await loadEntries();
    return;
  }
  showVaultMessage((result.data && result.data.error) || "Failed to update password.");
}

// ---------- 刪除密碼 ----------
async function deleteEntry(entry) {
  if (!confirm(`Are you sure you want to delete '${entry.name}'?`)) {
    return;
  }
  const result = await apiFetch(`/api/passwords/${entry.id}`, { method: "DELETE" });
  if (handleAuthLoss(result)) {
    return;
  }
  if (result.status === 200) {
    showVaultMessage(`Deleted '${entry.name}'.`);
    await loadEntries();
    return;
  }
  showVaultMessage((result.data && result.data.error) || "Failed to delete password.");
  if (result.status === 404) {
    await loadEntries();
  }
}

// ---------- 完整備註彈窗（唯讀，Esc 可關閉） ----------
function openNotesDialog(entry) {
  $("notes-dialog-title").textContent = `Notes for ${entry.name}`;
  const notes = (entry.notes || "").trim();
  $("notes-dialog-content").textContent = notes || "(No notes recorded)";
  $("notes-dialog").showModal();
}

// ---------- 初始化 ----------
function bindEvents() {
  $("login-form").addEventListener("submit", handleLogin);
  $("logout-button").addEventListener("click", handleLogout);
  $("add-form").addEventListener("submit", handleAdd);
  $("add-generate").addEventListener("click", () => generateInto($("add-password")));
  $("add-toggle").addEventListener("click", () => togglePasswordVisibility("add-password", "add-toggle"));
  $("search-input").addEventListener("input", renderTable);
  $("edit-form").addEventListener("submit", handleEditSave);
  $("edit-toggle").addEventListener("click", () => togglePasswordVisibility("edit-password", "edit-toggle"));
  $("edit-generate").addEventListener("click", () => generateInto($("edit-password")));
  $("edit-cancel").addEventListener("click", () => $("edit-dialog").close());
  $("notes-dialog-close").addEventListener("click", () => $("notes-dialog").close());
}

/**
 * 頁面載入：帶 localStorage 中的 token 呼叫 GET /api/session 確認登入狀態
 * （token 有效即直接顯示保險庫；無 token 或已過期則顯示登入畫面）。
 */
async function init() {
  bindEvents();
  const result = await apiFetch("/api/session");
  if (result.status === 200 && result.data && result.data.authenticated) {
    currentUser = result.data.username;
    showVaultView();
    await loadEntries();
    return;
  }
  if (result.status === 200 && result.data && result.data.authenticated === false) {
    // 伺服器明確回應「未登入」（無 token 或 token 已過期）：清除殘留 token，
    // 不讓過期 token 留在 localStorage 等到下次請求 401 才清
    if (getStoredToken()) {
      clearStoredToken();
    }
  }
  // status 0（伺服器不可達）或非 200／5xx：保留 token 不誤清——
  // 使用者啟動本地 API 後重新整理本頁即可自動登入
  showLoginView();
}

document.addEventListener("DOMContentLoaded", init);
