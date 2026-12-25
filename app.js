/**
 * NexaPass - Client-side Application
 *
 * A cross-platform password manager that runs in any browser (Windows & Mac).
 *
 * Security model:
 *  - Vault data is encrypted with AES-256-GCM via the Web Crypto API.
 *  - The encryption key is derived from the master password using PBKDF2-SHA256.
 *  - The master password is never stored; it exists only in memory while unlocked.
 *  - The encrypted vault is persisted in IndexedDB (same-origin storage).
 *  - Locking wipes the password and decrypted entries from memory.
 */

// ---------------------------------------------------------------
// Constants
// ---------------------------------------------------------------
const DB_NAME = "NexaPass";
const DB_VERSION = 1;
const STORE_NAME = "vault";
const VAULT_KEY = "vault";

const ALGORITHM = { name: "PBKDF2", hash: "SHA-256" };
const KEY_ITERATIONS = 200000;
const SALT_LENGTH = 16;   // bytes
const IV_LENGTH = 12;     // bytes for AES-GCM
const KEY_BITS = 256;

const AUTO_LOCK_MS = 5 * 60 * 1000; // 5 minutes

// ---------------------------------------------------------------
// DOM elements
// ---------------------------------------------------------------
const unlockScreen = document.getElementById("unlock-screen");
const appShell = document.getElementById("app-shell");

const masterPasswordInput = document.getElementById("master-password");
const unlockBtn = document.getElementById("unlock-btn");
const vaultHint = document.getElementById("vault-hint");
const lockBtn = document.getElementById("lock-btn");

const searchInput = document.getElementById("search-input");
const addEntryBtn = document.getElementById("add-entry-btn");
const exportBtn = document.getElementById("export-btn");
const importBtn = document.getElementById("import-btn");
const entryCount = document.getElementById("entry-count");

const entriesContainer = document.getElementById("entries-container");

const detailEmpty = document.querySelector(".detail-empty");
const detailContent = document.querySelector(".detail-content");

const entryModal = document.getElementById("entry-modal");
const modalBackdrop = document.getElementById("modal-backdrop");
const modalClose = document.getElementById("modal-close");
const modalTitle = document.getElementById("modal-title");
const entryForm = document.getElementById("entry-form");
const entryIdInput = document.getElementById("entry-id");
const fieldTitle = document.getElementById("field-title");
const fieldCategory = document.getElementById("field-category");
const fieldUsername = document.getElementById("field-username");
const fieldPassword = document.getElementById("field-password");
const fieldUrl = document.getElementById("field-url");
const fieldNotes = document.getElementById("field-notes");
const genPasswordBtn = document.getElementById("gen-password");
const toggleFieldPasswordBtn = document.getElementById("toggle-field-password");
const passwordStrength = document.getElementById("password-strength");
const strengthFill = document.getElementById("strength-fill");
const strengthText = document.getElementById("strength-text");

const detailTitle = document.getElementById("detail-title");
const detailUsername = document.getElementById("detail-username");
const detailPassword = document.getElementById("detail-password");
const detailUrl = document.getElementById("detail-url");
const detailCategory = document.getElementById("detail-category");
const detailNotes = document.getElementById("detail-notes");
const copyPasswordBtn = document.getElementById("copy-password");
const togglePasswordBtn = document.getElementById("toggle-password");
const editEntryBtn = document.getElementById("edit-entry-btn");
const deleteEntryBtn = document.getElementById("delete-entry-btn");
const favoriteToggleBtn = document.getElementById("favorite-toggle");
const copyUsernameBtn = document.getElementById("copy-username");
const copyUrlBtn = document.getElementById("copy-url");

const modalCancel = document.getElementById("modal-cancel");
const modalDeleteBtn = document.getElementById("modal-delete");
const fieldFavorite = document.getElementById("field-favorite");
const genLength = document.getElementById("gen-length");

const sidebarItems = document.querySelectorAll(".sidebar-item");

const toastEl = document.getElementById("toast");

// ---------------------------------------------------------------
// State
// ---------------------------------------------------------------
let state = {
  isUnlocked: false,
  masterPassword: null, // held only while unlocked (not the derived key)
  vault: { version: 1, entries: [] },
  vaultExists: false,
  selectedEntryId: null,
  activeGroup: "all", // "all" | "favorites" | category string
  searchQuery: "",
  passwordVisible: false,
  fieldPasswordVisible: false,
};

let autoLockTimer = null;

function resetAutoLock() {
  clearTimeout(autoLockTimer);
  if (state.isUnlocked) {
    autoLockTimer = setTimeout(lockVault, AUTO_LOCK_MS);
  }
}

// ---------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------

function showToast(message, type = "info") {
  toastEl.textContent = message;
  toastEl.className = `toast ${type} show`;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toastEl.classList.remove("show"), 2500);
}

function escapeHtml(text) {
  if (text == null) return "";
  const div = document.createElement("div");
  div.textContent = String(text);
  return div.innerHTML;
}

function generateId() {
  return (
    Date.now().toString(36) + Math.random().toString(36).substring(2, 9)
  );
}

function categoryLabel(cat) {
  const labels = {
    web: "Web",
    email: "Email",
    bank: "Banking",
    social: "Social",
    other: "Other",
  };
  return labels[cat] || cat || "Other";
}

function categoryColor(cat) {
  const colors = {
    web: "#2563eb",
    email: "#7c3aed",
    bank: "#059669",
    social: "#db2777",
    other: "#6b7280",
  };
  return colors[cat] || colors.other;
}

function entryIconFor(category) {
  const icons = {
    web: "🌐",
    email: "📧",
    bank: "🏦",
    social: "💬",
    other: "🗂️",
  };
  return icons[category] || icons.other;
}

function arrayBufferToBase64(buffer) {
  let binary = "";
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

// ---------------------------------------------------------------
// IndexedDB storage
// ---------------------------------------------------------------

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onerror = () => reject(req.error);
    req.onsuccess = () => resolve(req.result);
    req.onupgradeneeded = (event) => {
      const db = event.target.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
  });
}

function readVaultFromDb() {
  return openDb().then((db) => {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const store = tx.objectStore(STORE_NAME);
      const req = store.get(VAULT_KEY);
      req.onsuccess = () => resolve(req.result); // undefined if not present
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  });
}

function writeVaultToDb(ciphertextBase64) {
  return openDb().then((db) => {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const store = tx.objectStore(STORE_NAME);
      const req = store.put(ciphertextBase64, VAULT_KEY);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  });
}

// ---------------------------------------------------------------
// Vault storage: this device (IndexedDB) or a chosen folder (desktop)
// ---------------------------------------------------------------

const desktopVault = (window.nexapass && window.nexapass.vault) || null;
let vaultLocation = { mode: "local" };

// What this session last read from or wrote to the vault file. Replaced on
// every unlock, so work still in flight for an old session cannot touch it.
let sync = newSync(null, []);

function newSync(stored, entries) {
  return {
    folder: vaultLocation.mode === "folder" ? vaultLocation.folder : null,
    mtimeMs: stored ? stored.mtimeMs : null,
    data: stored ? stored.data : null,
    base: structuredClone(entries), // entries as they are in the file
  };
}

async function loadVaultLocation() {
  if (desktopVault) {
    try {
      vaultLocation = await desktopVault.getLocation();
    } catch (err) {
      vaultLocation = { mode: "local" };
    }
  }
  renderVaultLocation();
}

/** Returns { data, mtimeMs } for the current location, or null if no vault. */
async function readStoredVault() {
  if (vaultLocation.mode === "folder") {
    const result = await desktopVault.read(vaultLocation.folder);
    if (result.error) throw new Error(result.error);
    return result.data ? { data: result.data, mtimeMs: result.mtimeMs } : null;
  }
  const data = await readVaultFromDb();
  return data ? { data, mtimeMs: null } : null;
}

/** Store the ciphertext. Throws an error with `.conflict` if the file changed. */
async function writeStoredVault(target, data, { force = false } = {}) {
  if (target.folder) {
    const result = await desktopVault.write({
      folder: target.folder,
      data,
      expectedMtime: target.mtimeMs,
      force,
    });
    if (result.error) throw new Error(result.error);
    if (result.conflict) {
      const err = new Error("The vault file was changed on another computer.");
      err.conflict = true;
      throw err;
    }
    target.mtimeMs = result.mtimeMs;
  } else {
    await writeVaultToDb(data);
  }
  target.data = data;
}

// ---------------------------------------------------------------
// Web Crypto encryption / decryption
// ---------------------------------------------------------------

/**
 * Derive an AES-GCM key from the master password + salt.
 * Returns a CryptoKey.
 */
function deriveKey(password, salt) {
  return crypto.subtle
    .importKey("raw", new TextEncoder().encode(password), ALGORITHM, false, [
      "deriveKey",
    ])
    .then((baseKey) =>
      crypto.subtle.deriveKey(
        { ...ALGORITHM, salt, iterations: KEY_ITERATIONS },
        baseKey,
        { name: "AES-GCM", length: KEY_BITS },
        false,
        ["encrypt", "decrypt"]
      )
    );
}

/**
 * Encrypt a plaintext string with the master password.
 * Returns a base64 string: salt + iv + ciphertext(with tag appended).
 */
async function encryptVault(plaintext, password) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const key = await deriveKey(password, salt);

  const encoded = new TextEncoder().encode(plaintext);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoded
  ); // ciphertext includes the GCM tag

  const combined = new Uint8Array(salt.length + iv.length + ciphertext.byteLength);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(new Uint8Array(ciphertext), salt.length + iv.length);

  return arrayBufferToBase64(combined);
}

/**
 * Decrypt a vault blob with the master password.
 * Throws if the password is wrong or data is corrupted.
 */
async function decryptVault(ciphertextBase64, password) {
  const data = new Uint8Array(base64ToArrayBuffer(ciphertextBase64));

  const salt = data.slice(0, SALT_LENGTH);
  const iv = data.slice(SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
  const ciphertext = data.slice(SALT_LENGTH + IV_LENGTH);

  const key = await deriveKey(password, salt);

  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      ciphertext
    );
    return new TextDecoder().decode(decrypted);
  } catch (err) {
    throw new Error("Invalid master password");
  }
}

// ---------------------------------------------------------------
// Vault flow
// ---------------------------------------------------------------

/** On a computer without a vault yet, look for one in the synced folders. */
async function findCloudVault() {
  if (!desktopVault || vaultLocation.mode === "folder") return null;
  try {
    return (await desktopVault.detectFolders()).find((c) => c.hasVault) || null;
  } catch (err) {
    return null;
  }
}

async function checkVaultExists() {
  try {
    const stored = await readStoredVault();
    state.vaultExists = !!stored;
    if (stored) {
      vaultHint.textContent = "Existing vault found — enter your master password.";
      unlockBtn.textContent = "Unlock Vault";
    } else {
      const found = await findCloudVault();
      vaultHint.textContent = found
        ? `A NexaPass vault was found in ${found.provider}. To open it, choose Change below. ` +
          "Or choose a master password to create a separate new vault."
        : "No vault found yet — choose a master password to create a new vault.";
      unlockBtn.textContent = "Create Vault";
    }
  } catch (err) {
    console.error(err);
    state.vaultExists = false;
    vaultHint.textContent = err.message || "Unable to check vault status.";
    unlockBtn.textContent = "Unlock Vault";
  }
}

async function attemptUnlock() {
  const password = masterPasswordInput.value.trim();
  if (!password) {
    showToast("Please enter a master password", "error");
    masterPasswordInput.focus();
    return;
  }

  const idleLabel = unlockBtn.textContent;
  unlockBtn.disabled = true;
  unlockBtn.textContent = "Unlocking…";

  try {
    const stored = await readStoredVault();

    let vault;
    if (!stored) {
      // First-time setup: create an empty vault with this password.
      vault = { version: 1, entries: [] };
      const encrypted = await encryptVault(JSON.stringify(vault), password);
      sync = newSync(null, []);
      try {
        await writeStoredVault(sync, encrypted);
      } catch (err) {
        if (!err.conflict) throw err;
        await checkVaultExists();
        throw new Error("A vault just arrived in this folder. Enter its master password to open it.");
      }
      state.vaultExists = true;
    } else {
      let plaintext;
      try {
        plaintext = await decryptVault(stored.data, password);
      } catch (err) {
        throw new Error("Invalid master password");
      }
      try {
        vault = JSON.parse(plaintext);
      } catch (err) {
        throw new Error("Vault data is corrupted");
      }
      if (!vault || !Array.isArray(vault.entries)) {
        throw new Error("Vault data is corrupted");
      }
      sync = newSync(stored, vault.entries);
      state.vaultExists = true;
    }

    state.masterPassword = password;
    state.vault = vault;
    state.isUnlocked = true;

    unlockScreen.classList.add("hidden");
    appShell.classList.remove("hidden");

    masterPasswordInput.value = "";
    render();
    resetAutoLock();
    showToast("Vault unlocked", "success");
  } catch (err) {
    showToast(err.message || "Failed to unlock vault", "error");
    masterPasswordInput.focus();
  } finally {
    unlockBtn.disabled = false;
    unlockBtn.textContent = state.vaultExists ? "Unlock Vault" : idleLabel;
  }
}

async function lockVault() {
  state.masterPassword = null;
  state.vault = { version: 1, entries: [] };
  state.isUnlocked = false;
  state.selectedEntryId = null;
  state.passwordVisible = false;
  state.searchQuery = "";
  state.activeGroup = "all";
  clearTimeout(autoLockTimer);

  closeModal();
  searchInput.value = "";
  sidebarItems.forEach((b) =>
    b.classList.toggle("active", b.dataset.group === "all")
  );

  appShell.classList.add("hidden");
  unlockScreen.classList.remove("hidden");
  masterPasswordInput.focus();

  showToast("Vault locked", "info");
}

// Saves and refreshes run one at a time, in order.
let syncQueue = Promise.resolve();
let syncPending = 0;

function enqueueSync(job) {
  syncPending++;
  const run = syncQueue.then(job).finally(() => syncPending--);
  syncQueue = run.catch(() => {});
  return run;
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Read the shared file, waiting out a sync client that is still writing it. */
async function readSharedVault(folder, attempts) {
  for (let i = 1; ; i++) {
    const result = await desktopVault.read(folder);
    if (!result.error) return result.data ? result : null;
    if (i >= attempts) throw new Error(result.error);
    await pause(600);
  }
}

/**
 * Bring changes made on another computer into `session.vault`.
 * Returns true if the entries shown here changed.
 */
async function pullSharedVault(session, { attempts = 1, canApply = () => true } = {}) {
  const { vault, password, sync: target } = session;
  const stored = await readSharedVault(target.folder, attempts);
  if (!stored) {
    target.mtimeMs = null;
    return false;
  }
  if (stored.data === target.data) {
    target.mtimeMs = stored.mtimeMs; // only the timestamp moved
    return false;
  }

  let remote = null;
  try {
    remote = JSON.parse(await decryptVault(stored.data, password));
  } catch (err) {
    // another master password
  }
  const readable = !!remote && Array.isArray(remote.entries);
  if (!canApply()) return false;

  let base = target.base;
  if (!readable || NPMerge.looksReplaced(base, remote.entries)) {
    const choice = await askChoice(
      "Vault file was replaced",
      "The shared vault file was replaced by a different vault" +
        (readable ? " that has none of your entries" : " with another master password") +
        ". Your entries are still open here. You can put them back in the shared file " +
        "(the other vault is kept as a backup file next to it), or lock and open the other vault.",
      [
        { id: "open", label: "Open the other vault" },
        { id: "restore", label: "Put my entries back", primary: true },
      ],
      { cancel: false }
    );
    if (choice === "open") {
      if (state.vault === vault) await lockVault();
      const err = new Error("Locked to open the other vault");
      err.handled = true;
      throw err;
    }
    const backup = await desktopVault.backup(target.folder);
    if (backup.error) throw new Error(backup.error);
    session.restore = true;
    base = [];
    if (!readable) remote = { entries: [] };
  }

  const merged = NPMerge.mergeEntries(base, vault.entries, remote.entries, generateId);
  const changed = !NPMerge.sameEntries(merged, vault.entries);
  vault.entries = merged;
  target.base = structuredClone(remote.entries);
  target.data = stored.data;
  target.mtimeMs = stored.mtimeMs;
  return changed;
}

async function pushVault(session) {
  const { vault, password, sync: target } = session;
  for (let attempt = 1; ; attempt++) {
    const entries = structuredClone(vault.entries);
    const encrypted = await encryptVault(JSON.stringify({ ...vault, entries }), password);
    try {
      await writeStoredVault(target, encrypted);
      target.base = entries;
      return;
    } catch (err) {
      if (!err.conflict || attempt >= 5) throw err;
      await pullSharedVault(session, { attempts: 5 });
    }
  }
}

function currentSession() {
  return { vault: state.vault, password: state.masterPassword, sync };
}

async function saveVault() {
  if (!state.isUnlocked || !state.masterPassword) return;
  const session = currentSession();
  await enqueueSync(() => pushVault(session));
  resetAutoLock();
}

// ---------------------------------------------------------------
// Live updates from other computers
// ---------------------------------------------------------------

const SYNC_POLL_MS = 2000;

async function checkForRemoteChanges() {
  if (!desktopVault || vaultLocation.mode !== "folder" || syncPending) return;

  if (!state.isUnlocked) {
    if (unlockBtn.disabled) return;
    const { mtimeMs } = await desktopVault.stat();
    if (!state.isUnlocked && !unlockBtn.disabled && (mtimeMs != null) !== state.vaultExists) {
      await checkVaultExists();
    }
    return;
  }

  // Leave the list alone while an entry is being edited; saving it merges.
  const session = currentSession();
  const canApply = () =>
    state.isUnlocked && state.vault === session.vault && entryModal.classList.contains("hidden");
  if (!canApply()) return;

  await enqueueSync(async () => {
    const { mtimeMs } = await desktopVault.stat();
    if (mtimeMs == null || mtimeMs === session.sync.mtimeMs || !canApply()) return;
    const changed = await pullSharedVault(session, { canApply });
    if (session.restore) await pushVault(session);
    if (!changed || state.vault !== session.vault) return;
    if (!currentEntry()) state.selectedEntryId = null;
    const scroll = entriesContainer.scrollTop;
    render();
    entriesContainer.scrollTop = scroll;
    showToast("Updated with changes from another computer", "info");
  });
}

let remoteCheckRunning = false;

async function pollRemoteChanges() {
  if (remoteCheckRunning) return;
  remoteCheckRunning = true;
  try {
    await checkForRemoteChanges();
  } catch (err) {
    // Usually a half-synced file: the next check tries again.
    if (!err.handled) console.warn("Could not refresh the vault:", err.message);
  } finally {
    remoteCheckRunning = false;
  }
}

if (desktopVault) {
  setInterval(pollRemoteChanges, SYNC_POLL_MS);
  window.addEventListener("focus", pollRemoteChanges);
}

// ---------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------

function filterEntries() {
  const q = state.searchQuery.toLowerCase();
  const group = state.activeGroup;

  return state.vault.entries.filter((entry) => {
    if (group === "favorites" && !entry.favorite) return false;
    if (group !== "all" && group !== "favorites" && entry.category !== group)
      return false;

    if (q) {
      const haystack = [
        entry.title,
        entry.username,
        entry.url,
        entry.category,
        entry.notes,
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }

    return true;
  });
}

const GROUP_TITLES = {
  all: "All Entries",
  favorites: "Favorites",
  web: "Web",
  email: "Email",
  bank: "Banking",
  social: "Social",
  other: "Other",
};

const CATEGORY_ICONS = { web: "globe", email: "mail", bank: "bank", social: "chat", other: "folder" };

let sortState = (() => {
  try {
    const saved = JSON.parse(localStorage.getItem("nexapass-sort") || "null");
    if (saved && saved.key) return saved;
  } catch (e) {}
  return { key: "title", dir: 1 };
})();

function icon(name, cls) {
  return window.NPIcons ? window.NPIcons.icon(name, cls) : "";
}

function hostOf(url) {
  const u = (url || "").trim();
  if (!u) return "";
  try {
    return new URL(/^https?:\/\//i.test(u) ? u : `https://${u}`).hostname.replace(/^www\./, "");
  } catch (e) {
    return u;
  }
}

function formatDate(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  }
  return d.toLocaleDateString([], {
    month: "short",
    day: "numeric",
    year: d.getFullYear() === now.getFullYear() ? undefined : "numeric",
  });
}

function avatarHtml(entry, large) {
  const color = categoryColor(entry.category);
  const letter = escapeHtml(((entry.title || "?").trim()[0] || "?").toUpperCase());
  return `<div class="entry-avatar${large ? " entry-avatar-lg" : ""}" style="--av:${color}">${letter}</div>`;
}

function sortEntries(list) {
  const { key, dir } = sortState;
  const val = (e) => {
    if (key === "updatedAt") return e.updatedAt || e.createdAt || 0;
    if (key === "url") return hostOf(e.url).toLowerCase();
    return (e[key] || "").toString().toLowerCase();
  };
  return list.slice().sort((a, b) => {
    const va = val(a);
    const vb = val(b);
    if (!va !== !vb) return va ? -1 : 1; // empty values always last
    if (va < vb) return -1 * dir;
    if (va > vb) return 1 * dir;
    return (a.title || "").localeCompare(b.title || "");
  });
}

function renderCounts() {
  const entries = state.vault.entries;
  const counts = { all: entries.length, favorites: entries.filter((e) => e.favorite).length };
  ["web", "email", "bank", "social", "other"].forEach((c) => {
    counts[c] = entries.filter((e) => (e.category || "other") === c).length;
  });
  document.querySelectorAll("[data-count]").forEach((el) => {
    const n = counts[el.dataset.count] || 0;
    el.textContent = n ? String(n) : "";
  });
}

function renderSortHeader() {
  document.querySelectorAll("#entries-header [data-sort]").forEach((col) => {
    const active = col.dataset.sort === sortState.key;
    col.classList.toggle("sorted", active);
    col.querySelector(".sort-ind").textContent = active ? (sortState.dir === 1 ? "▲" : "▼") : "";
  });
}

function renderEntries() {
  const filtered = sortEntries(filterEntries());
  entriesContainer.innerHTML = "";
  entryCount.textContent = String(filtered.length);
  document.getElementById("entries-group-title").textContent =
    GROUP_TITLES[state.activeGroup] || "Entries";
  renderCounts();
  renderSortHeader();

  if (filtered.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state";
    const hasAny = state.vault.entries.length > 0;
    empty.innerHTML = `
      <div class="empty-icon">${icon(hasAny ? "search" : "key")}</div>
      <h3>${hasAny ? "No matching entries" : "Your vault is empty"}</h3>
      <p>${hasAny ? "Try a different search or group." : "Choose “New Entry” to save your first password."}</p>
    `;
    entriesContainer.appendChild(empty);
    return;
  }

  filtered.forEach((entry) => {
    const li = document.createElement("li");
    const selected = state.selectedEntryId === entry.id;
    li.className = `entry-item${selected ? " selected" : ""}`;
    li.dataset.id = entry.id;
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", selected ? "true" : "false");

    li.innerHTML = `
      <div class="col col-title">
        ${avatarHtml(entry)}
        <span class="entry-title">${escapeHtml(entry.title)}</span>
        ${entry.favorite ? `<span class="fav-star" title="Favorite">${icon("starFilled")}</span>` : ""}
      </div>
      <div class="col col-user">${entry.username ? escapeHtml(entry.username) : '<span class="muted">—</span>'}</div>
      <div class="col col-url">${entry.url ? escapeHtml(hostOf(entry.url)) : '<span class="muted">—</span>'}</div>
      <div class="col col-mod">${escapeHtml(formatDate(entry.updatedAt || entry.createdAt))}</div>
    `;

    li.addEventListener("click", () => selectEntry(entry.id));
    li.addEventListener("dblclick", () => openModal(entry));
    entriesContainer.appendChild(li);
  });

  const sel = entriesContainer.querySelector(".entry-item.selected");
  if (sel) sel.scrollIntoView({ block: "nearest" });
}

function moveSelection(delta) {
  const ids = [...entriesContainer.querySelectorAll(".entry-item")].map((li) => li.dataset.id);
  if (!ids.length) return;
  const i = ids.indexOf(state.selectedEntryId);
  const next = i === -1 ? (delta > 0 ? 0 : ids.length - 1) : Math.min(ids.length - 1, Math.max(0, i + delta));
  selectEntry(ids[next]);
}

function renderDetail() {
  if (!state.selectedEntryId) {
    detailEmpty.classList.remove("hidden");
    detailContent.classList.add("hidden");
    return;
  }

  const entry = state.vault.entries.find((e) => e.id === state.selectedEntryId);
  if (!entry) {
    detailEmpty.classList.remove("hidden");
    detailContent.classList.add("hidden");
    return;
  }

  detailEmpty.classList.add("hidden");
  detailContent.classList.remove("hidden");

  detailTitle.textContent = entry.title || "";
  detailUsername.textContent = entry.username || "";
  detailPassword.textContent = state.passwordVisible
    ? entry.password || ""
    : "•".repeat((entry.password || "").length || 8);
  detailCategory.innerHTML = `${icon(CATEGORY_ICONS[entry.category] || "folder")}${escapeHtml(
    categoryLabel(entry.category)
  )}`;
  detailNotes.textContent = entry.notes || "";
  document.getElementById("notes-card").classList.toggle("hidden", !entry.notes);
  document.getElementById("detail-avatar").outerHTML = avatarHtml(entry, true).replace(
    'class="entry-avatar',
    'id="detail-avatar" class="entry-avatar'
  );
  togglePasswordBtn.innerHTML = icon(state.passwordVisible ? "eyeOff" : "eye");
  const meta = [];
  const fmt = (ts) =>
    new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  if (entry.updatedAt) meta.push(`Modified ${fmt(entry.updatedAt)}`);
  if (entry.createdAt && entry.createdAt !== entry.updatedAt) meta.push(`Created ${fmt(entry.createdAt)}`);
  document.getElementById("detail-meta").textContent = meta.join(" · ");

  // Favorite state
  favoriteToggleBtn.innerHTML = icon(entry.favorite ? "starFilled" : "star");
  favoriteToggleBtn.classList.toggle("active", !!entry.favorite);

  // Only show copy buttons when there is something to copy
  copyUsernameBtn.classList.toggle("hidden", !entry.username);
  copyUrlBtn.classList.toggle("hidden", !entry.url);
  detailUsername.classList.toggle("muted", !entry.username);
  if (!entry.username) detailUsername.textContent = "—";
  detailUrl.classList.toggle("muted", !entry.url);

  // Website link
  const url = (entry.url || "").trim();
  detailUrl.textContent = url || "—";
  if (url) {
    detailUrl.href = /^https?:\/\//i.test(url) ? url : `https://${url}`;
  } else {
    detailUrl.removeAttribute("href");
  }
}

function render() {
  renderEntries();
  renderDetail();
}

function selectEntry(id) {
  state.selectedEntryId = id;
  renderEntries();
  renderDetail();
  resetAutoLock();
}

// ---------------------------------------------------------------
// Add / Edit entry modal
// ---------------------------------------------------------------

function openModal(entry = null) {
  entryForm.reset();
  entryIdInput.value = "";
  modalTitle.textContent = entry ? "Edit Entry" : "Add Entry";

  if (entry) {
    entryIdInput.value = entry.id;
    fieldTitle.value = entry.title || "";
    fieldCategory.value = entry.category || "web";
    fieldUsername.value = entry.username || "";
    fieldPassword.value = entry.password || "";
    fieldUrl.value = entry.url || "";
    fieldNotes.value = entry.notes || "";
  }

  fieldFavorite.checked = entry ? !!entry.favorite : false;
  modalDeleteBtn.classList.toggle("hidden", !entry);

  fieldPassword.type = "password";
  toggleFieldPasswordBtn.innerHTML = icon("eye");
  updatePasswordStrength(fieldPassword.value);

  entryModal.classList.remove("hidden");
  fieldTitle.focus();
}

function closeModal() {
  entryModal.classList.add("hidden");
  entryForm.reset();
  updatePasswordStrength("");
}

async function handleEntryFormSubmit(e) {
  e.preventDefault();

  const id = entryIdInput.value || generateId();
  const entry = {
    id,
    title: fieldTitle.value.trim(),
    category: fieldCategory.value,
    username: fieldUsername.value.trim(),
    password: fieldPassword.value,
    url: fieldUrl.value.trim(),
    notes: fieldNotes.value.trim(),
    favorite: !!fieldFavorite.checked,
    createdAt: Date.now(),
    updatedAt: Date.now(),
  };

  const existing = state.vault.entries.find((e) => e.id === id);
  if (existing) {
    entry.createdAt = existing.createdAt;
    const idx = state.vault.entries.findIndex((e) => e.id === id);
    state.vault.entries[idx] = entry;
  } else {
    state.vault.entries.push(entry);
    entryIdInput.value = id; // if saving fails, a retry updates this entry
  }

  try {
    await saveVault();
    render();
    state.selectedEntryId = id;
    renderDetail();
    closeModal();
    showToast(existing ? "Entry updated" : "Entry added", "success");
  } catch (err) {
    if (err.handled) return;
    showToast("Failed to save entry: " + err.message, "error");
  }
}

// ---------------------------------------------------------------
// Delete
// ---------------------------------------------------------------

async function deleteSelectedEntry() {
  if (!state.selectedEntryId) return;
  if (!confirm("Delete this entry? This cannot be undone.")) return;

  state.vault.entries = state.vault.entries.filter(
    (e) => e.id !== state.selectedEntryId
  );

  try {
    await saveVault();
    state.selectedEntryId = null;
    render();
    showToast("Entry deleted", "info");
  } catch (err) {
    if (err.handled) return;
    showToast("Failed to delete entry: " + err.message, "error");
  }
}

// ---------------------------------------------------------------
// Copy / reveal password
// ---------------------------------------------------------------

function currentEntry() {
  return state.vault.entries.find((e) => e.id === state.selectedEntryId);
}

async function copyToClipboard(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label} copied to clipboard`, "success");
    // Clear the clipboard after 30 seconds to limit exposure
    setTimeout(() => {
      navigator.clipboard.writeText("").catch(() => {});
    }, 30000);
  } catch (err) {
    showToast(`Failed to copy ${label.toLowerCase()}`, "error");
  }
}

async function copyPasswordToClipboard() {
  const entry = currentEntry();
  if (!entry || !entry.password) return;
  await copyToClipboard(entry.password, "Password");
}

async function copyUsername() {
  const entry = currentEntry();
  if (!entry || !entry.username) return;
  await copyToClipboard(entry.username, "Username");
}

async function copyUrl() {
  const entry = currentEntry();
  if (!entry || !entry.url) return;
  await copyToClipboard(entry.url, "Website");
}

// Keyboard shortcuts (KeePass-style):
//   Cmd/Ctrl+B  copy the selected entry's username
//   Cmd/Ctrl+C  copy the selected entry's password (normal text copy still
//               works while typing in a field or when text is selected)
//   Cmd/Ctrl+F  search · Cmd/Ctrl+N new entry · ↑/↓ move · Enter edit
const IS_MAC = /mac/i.test(navigator.platform || navigator.userAgent);
const MOD_LABEL = IS_MAC ? "⌘" : "Ctrl+";

function isTypingTarget(el) {
  if (!el) return false;
  const tag = el.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
}

function handleCopyShortcut(e) {
  if (!state.isUnlocked || !state.selectedEntryId) return false;
  const mod = IS_MAC ? e.metaKey : e.ctrlKey;
  if (!mod || e.altKey || e.shiftKey) return false;
  const key = e.key.toLowerCase();
  if (key !== "b" && key !== "c") return false;
  if (isTypingTarget(document.activeElement)) return false;
  if (key === "c") {
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && sel.toString().trim()) return false;
  }
  const entry = currentEntry();
  if (!entry) return false;
  e.preventDefault();
  if (key === "b") {
    if (entry.username) copyUsername();
    else showToast("This entry has no username", "info");
  } else {
    copyPasswordToClipboard();
  }
  resetAutoLock();
  return true;
}

function applyShortcutHints() {
  copyUsernameBtn.title = `Copy username (${MOD_LABEL}B)`;
  copyPasswordBtn.title = `Copy password (${MOD_LABEL}C)`;
  const hint = document.getElementById("shortcut-hint");
  if (hint) {
    hint.textContent = `${MOD_LABEL}B copy username · ${MOD_LABEL}C copy password`;
  }
}

async function toggleFavorite() {
  const entry = currentEntry();
  if (!entry) return;
  entry.favorite = !entry.favorite;
  try {
    await saveVault();
    renderEntries();
    renderDetail();
    showToast(entry.favorite ? "Added to favorites" : "Removed from favorites", "info");
  } catch (err) {
    if (err.handled) return;
    showToast("Failed to update favorite: " + err.message, "error");
  }
}

function togglePasswordVisibility() {
  state.passwordVisible = !state.passwordVisible;
  renderDetail();
}

// ---------------------------------------------------------------
// Password generator
// ---------------------------------------------------------------

/**
 * Cryptographically secure random integer in [0, max) without modulo bias.
 */
function secureRandomInt(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

function pickRandom(chars) {
  return chars[secureRandomInt(chars.length)];
}

function generatePassword(length = 16) {
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const digits = "0123456789";
  const symbols = "!@#$%^&*()-_=+[]{};:,.<>?";
  const all = lower + upper + digits + symbols;

  const chars = [
    pickRandom(lower),
    pickRandom(upper),
    pickRandom(digits),
    pickRandom(symbols),
  ];
  while (chars.length < length) {
    chars.push(pickRandom(all));
  }

  // Fisher-Yates shuffle (cryptographically random)
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join("");
}

function passwordStrengthMeter(password) {
  let score = 0;
  if (password.length >= 8) score++;
  if (password.length >= 12) score++;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
  if (/\d/.test(password)) score++;
  if (/[^a-zA-Z\d]/.test(password)) score++;
  return Math.min(score, 4);
}

function updatePasswordStrength(password) {
  if (!password) {
    passwordStrength.style.display = "none";
    return;
  }

  const score = passwordStrengthMeter(password);
  const labels = ["Too weak", "Weak", "Fair", "Good", "Strong"];
  const colors = ["#dc2626", "#f59e0b", "#eab308", "#3b82f6", "#059669"];

  passwordStrength.style.display = "block";
  strengthFill.style.width = `${(score / 4) * 100}%`;
  strengthFill.style.backgroundColor = colors[score] || colors[0];
  strengthText.textContent = labels[score] || labels[0];
  strengthText.style.color = colors[score] || colors[0];
}

// ---------------------------------------------------------------
// Import / Export (JSON)
// ---------------------------------------------------------------

function exportVault() {
  if (!state.isUnlocked) return;

  try {
    const json = JSON.stringify(state.vault, null, 2);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `nexapass-vault-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast("Vault exported to JSON", "success");
  } catch (err) {
    showToast("Export failed: " + err.message, "error");
  }
}

function importVault() {
  if (!state.isUnlocked) return;

  const input = document.createElement("input");
  input.type = "file";
  input.accept = ".json";
  input.onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const imported = JSON.parse(text);
      if (!imported || !Array.isArray(imported.entries)) {
        throw new Error("Invalid vault file format");
      }
      imported.entries.forEach((entry) => {
        entry.id = entry.id || generateId();
        entry.updatedAt = Date.now();
        state.vault.entries.push(entry);
      });
      await saveVault();
      render();
      showToast(`Imported ${imported.entries.length} entries`, "success");
    } catch (err) {
      if (err.handled) return;
      showToast("Import failed: " + err.message, "error");
    }
  };
  input.click();
}

// ---------------------------------------------------------------
// Event listeners
// ---------------------------------------------------------------

unlockBtn.addEventListener("click", attemptUnlock);
masterPasswordInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") attemptUnlock();
});

lockBtn.addEventListener("click", lockVault);

searchInput.addEventListener("input", (e) => {
  state.searchQuery = e.target.value;
  renderEntries();
  resetAutoLock();
});

addEntryBtn.addEventListener("click", () => openModal());

modalClose.addEventListener("click", closeModal);
modalBackdrop.addEventListener("click", closeModal);
modalCancel.addEventListener("click", closeModal);

modalDeleteBtn.addEventListener("click", async () => {
  const id = entryIdInput.value;
  if (!id) return;
  if (!confirm("Delete this entry? This cannot be undone.")) return;

  state.vault.entries = state.vault.entries.filter((e) => e.id !== id);
  if (state.selectedEntryId === id) state.selectedEntryId = null;

  try {
    await saveVault();
    closeModal();
    render();
    showToast("Entry deleted", "info");
  } catch (err) {
    if (err.handled) return;
    showToast("Failed to delete entry: " + err.message, "error");
  }
});

// Sidebar: groups + categories
sidebarItems.forEach((btn) => {
  btn.addEventListener("click", () => {
    sidebarItems.forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.activeGroup = btn.dataset.group || btn.dataset.category || "all";
    renderEntries();
    resetAutoLock();
  });
});

entryForm.addEventListener("submit", handleEntryFormSubmit);

genPasswordBtn.addEventListener("click", () => {
  const length = parseInt(genLength.value, 10) || 16;
  const pw = generatePassword(length);
  fieldPassword.value = pw;
  fieldPassword.type = "text";
  state.fieldPasswordVisible = true;
  toggleFieldPasswordBtn.innerHTML = icon("eyeOff");
  updatePasswordStrength(pw);
  showToast(`Generated a ${length}-character password`, "success");
});

toggleFieldPasswordBtn.addEventListener("click", () => {
  state.fieldPasswordVisible = !state.fieldPasswordVisible;
  fieldPassword.type = state.fieldPasswordVisible ? "text" : "password";
  toggleFieldPasswordBtn.innerHTML = icon(state.fieldPasswordVisible ? "eyeOff" : "eye");
});

fieldPassword.addEventListener("input", (e) => {
  updatePasswordStrength(e.target.value);
});

copyPasswordBtn.addEventListener("click", copyPasswordToClipboard);
copyUsernameBtn.addEventListener("click", copyUsername);
copyUrlBtn.addEventListener("click", copyUrl);
togglePasswordBtn.addEventListener("click", togglePasswordVisibility);
favoriteToggleBtn.addEventListener("click", toggleFavorite);
deleteEntryBtn.addEventListener("click", deleteSelectedEntry);
editEntryBtn.addEventListener("click", () => {
  const entry = currentEntry();
  if (entry) openModal(entry);
});

window.addEventListener("keydown", (e) => {
  if (!choiceModal.classList.contains("hidden")) return;
  if (!locationModal.classList.contains("hidden")) {
    if (e.key === "Escape") closeLocationDialog();
    return;
  }
  if (!aboutModal.classList.contains("hidden")) {
    if (e.key === "Escape") closeAbout();
    return;
  }
  if (!appearancePop.classList.contains("hidden") && e.key === "Escape") {
    closeAppearance();
    return;
  }
  const modalOpen = !entryModal.classList.contains("hidden");
  if (!modalOpen && handleCopyShortcut(e)) return;
  if (!modalOpen && state.isUnlocked) {
    const mod = IS_MAC ? e.metaKey : e.ctrlKey;
    if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "f") {
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
      return;
    }
    if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "n") {
      e.preventDefault();
      openModal();
      return;
    }
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !isTypingTarget(e.target)) {
      e.preventDefault();
      moveSelection(e.key === "ArrowDown" ? 1 : -1);
      return;
    }
    if (e.key === "ArrowDown" && e.target === searchInput) {
      e.preventDefault();
      searchInput.blur();
      moveSelection(1);
      return;
    }
    if (e.key === "Enter" && !isTypingTarget(e.target) && state.selectedEntryId &&
        !e.target.closest("button")) {
      const entry = currentEntry();
      if (entry) openModal(entry);
      return;
    }
  }
  if (e.key === "Escape" && modalOpen) {
    closeModal();
    return;
  }
  if (modalOpen) return;
  if ((e.key === "Delete" || e.key === "Backspace") && state.selectedEntryId) {
    if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA")
      return;
    deleteSelectedEntry();
  }
});

exportBtn.addEventListener("click", exportVault);
importBtn.addEventListener("click", importVault);

// ---------------------------------------------------------------
// Choice dialog (small promise-based replacement for confirm())
// ---------------------------------------------------------------

const choiceModal = document.getElementById("choice-modal");

function askChoice(title, message, buttons, { cancel = true } = {}) {
  return new Promise((resolve) => {
    document.getElementById("choice-title").textContent = title;
    document.getElementById("choice-message").textContent = message;
    const actions = document.getElementById("choice-actions");
    actions.innerHTML = "";
    const all = cancel ? [{ id: null, label: "Cancel" }, ...buttons] : buttons;
    all.forEach((b) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn ${b.primary ? "btn-primary" : b.danger ? "btn-danger-ghost" : "btn-ghost"}`;
      btn.textContent = b.label;
      btn.addEventListener("click", () => {
        choiceModal.classList.add("hidden");
        resolve(b.id);
      });
      actions.appendChild(btn);
    });
    choiceModal.classList.remove("hidden");
  });
}

// ---------------------------------------------------------------
// Vault location dialog (desktop only)
// ---------------------------------------------------------------

const locationModal = document.getElementById("location-modal");
const locationOptions = document.getElementById("location-options");
const locationRevealBtn = document.getElementById("location-reveal");

function deviceLabel() {
  const p = (navigator.platform || "").toLowerCase();
  if (p.includes("mac")) return "On this Mac";
  if (p.includes("win")) return "On this PC";
  return "On this device";
}

function locationName(loc) {
  if (!loc || loc.mode !== "folder") return deviceLabel();
  return loc.provider ? loc.provider : "Custom folder";
}

function renderVaultLocation() {
  if (!desktopVault) {
    document.querySelectorAll(".desktop-only").forEach((el) => el.classList.add("hidden"));
    return;
  }
  document.querySelectorAll("[data-location-name]").forEach((el) => {
    el.textContent = locationName(vaultLocation);
  });
  document.querySelectorAll("[data-location-path]").forEach((el) => {
    el.textContent = vaultLocation.mode === "folder" ? vaultLocation.folder : "";
    el.title = el.textContent;
  });
  locationRevealBtn.classList.toggle("hidden", vaultLocation.mode !== "folder");
}

function sameLocation(a, b) {
  if (a.mode !== b.mode) return false;
  return a.mode !== "folder" || a.folder === b.folder;
}

function optionButton({ title, detail, badge, active, onClick }) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "location-option" + (active ? " active" : "");
  const t = document.createElement("div");
  t.className = "location-option-title";
  t.textContent = title;
  if (badge) {
    const b = document.createElement("span");
    b.className = "location-badge";
    b.textContent = badge;
    t.appendChild(b);
  }
  btn.appendChild(t);
  if (detail) {
    const d = document.createElement("div");
    d.className = "location-option-detail";
    d.textContent = detail;
    btn.appendChild(d);
  }
  btn.addEventListener("click", onClick);
  return btn;
}

async function renderLocationOptions() {
  locationOptions.innerHTML = "";
  const local = { mode: "local" };
  locationOptions.appendChild(
    optionButton({
      title: deviceLabel(),
      detail: "Stored privately inside NexaPass on this computer.",
      badge: vaultLocation.mode !== "folder" ? "Current" : "",
      active: vaultLocation.mode !== "folder",
      onClick: () => switchVaultLocation(local),
    })
  );

  let detected = [];
  try {
    detected = await desktopVault.detectFolders();
  } catch (err) {}
  detected.forEach((c) => {
    const target = { mode: "folder", folder: c.folder, provider: c.provider };
    const current = sameLocation(vaultLocation, target);
    locationOptions.appendChild(
      optionButton({
        title: c.provider,
        detail: c.folder,
        badge: current ? "Current" : c.hasVault ? "Vault found" : "",
        active: current,
        onClick: () => switchVaultLocation(target),
      })
    );
  });

  if (vaultLocation.mode === "folder" && !detected.some((c) => c.folder === vaultLocation.folder)) {
    locationOptions.appendChild(
      optionButton({
        title: locationName(vaultLocation),
        detail: vaultLocation.folder,
        badge: "Current",
        active: true,
        onClick: () => {},
      })
    );
  }

  locationOptions.appendChild(
    optionButton({
      title: "Choose another folder…",
      detail: detected.length
        ? "Any folder, for example a shared or network drive."
        : "No OneDrive, iCloud Drive, Google Drive or Dropbox folder was found. Pick any folder.",
      onClick: async () => {
        const picked = await desktopVault.chooseFolder();
        if (picked) {
          await switchVaultLocation({ mode: "folder", folder: picked.folder, provider: picked.provider });
        }
      },
    })
  );
}

async function openLocationDialog() {
  if (!desktopVault) return;
  await loadVaultLocation();
  locationModal.classList.remove("hidden");
  await renderLocationOptions();
}

function closeLocationDialog() {
  locationModal.classList.add("hidden");
}

/** Read the ciphertext stored at a location without changing anything. */
async function peekVault(loc) {
  if (loc.mode === "folder") {
    const result = await desktopVault.read(loc.folder);
    if (result.error) throw new Error(result.error);
    return result.data || null;
  }
  return (await readVaultFromDb()) || null;
}

async function putVault(loc, data) {
  if (loc.mode === "folder") {
    // Never forced: an existing vault in the folder is not replaced.
    const result = await desktopVault.write({ folder: loc.folder, data });
    if (result.error) throw new Error(result.error);
    if (result.conflict) throw new Error("that folder already has a vault. Choose it again to open it.");
    return;
  }
  await writeVaultToDb(data);
}

async function switchVaultLocation(target) {
  if (sameLocation(vaultLocation, target)) return;
  const targetName = target.mode === "folder" ? locationName(target) : deviceLabel().replace(/^On /, "");

  try {
    let source = null;
    try {
      source = await peekVault(vaultLocation);
    } catch (err) {
      source = null; // current location unreachable: nothing to move
    }
    const existing = await peekVault(target);
    let keepsCurrentVault = true;

    if (source && !existing) {
      await putVault(target, source);
      showToast(`Vault moved to ${targetName}`, "success");
    } else if (source && existing && source !== existing) {
      // A vault in a folder may be shared with other computers, so it can only
      // be opened, never replaced.
      const buttons = [{ id: "use", label: "Open that vault", primary: true }];
      if (target.mode !== "folder") {
        buttons.unshift({ id: "replace", label: "Replace with my vault", danger: true });
      }
      const choice = await askChoice(
        "A vault is already there",
        target.mode === "folder"
          ? `${targetName} already has a NexaPass vault. NexaPass will open it with its own ` +
              "master password. Nothing in it is changed, and your current vault stays where it is."
          : "This computer already has its own NexaPass vault. You can open it with its own master " +
              "password, or replace it with a copy of your current vault.",
        buttons
      );
      if (!choice) return;
      if (choice === "replace") {
        await putVault(target, source);
        showToast(`Vault moved to ${targetName}`, "success");
      } else {
        keepsCurrentVault = false;
      }
    } else if (!source && existing) {
      keepsCurrentVault = false;
    }

    vaultLocation = await desktopVault.setLocation(
      target.mode === "folder" ? { mode: "folder", folder: target.folder } : { mode: "local" }
    );
    renderVaultLocation();

    if (state.isUnlocked && !keepsCurrentVault) {
      await lockVault();
      showToast(`Switched to the vault in ${targetName}. Unlock it with its master password.`, "info");
    } else if (state.isUnlocked) {
      // Reload from the new place, so what is shown matches what is stored.
      const stored = await readStoredVault();
      const { entries } = JSON.parse(await decryptVault(stored.data, state.masterPassword));
      state.vault.entries = entries;
      sync = newSync(stored, entries);
      if (!currentEntry()) state.selectedEntryId = null;
      render();
    } else if (!keepsCurrentVault || !source) {
      showToast(`Vault location: ${targetName}`, "info");
    }
    await checkVaultExists();
    await renderLocationOptions();
  } catch (err) {
    showToast("Could not change vault location: " + err.message, "error");
  }
}

document.querySelectorAll(".location-open").forEach((btn) => {
  btn.addEventListener("click", openLocationDialog);
});
locationModal.querySelectorAll("[data-location-close]").forEach((el) => {
  el.addEventListener("click", closeLocationDialog);
});
locationRevealBtn.addEventListener("click", () => desktopVault && desktopVault.reveal());

// ---------------------------------------------------------------
// Appearance (system / light / dark)
// ---------------------------------------------------------------

const THEME_KEY = "nexapass-theme";
const ACCENT_KEY = "nexapass-accent";
const THEME_ORDER = ["system", "light", "dark"];
const THEME_ICONS = { system: "system", light: "sun", dark: "moon" };
const ACCENTS = [
  { id: "blue", name: "Classic blue", color: "#2563eb" },
  { id: "sky", name: "Sky blue", color: "#0ea5e9" },
  { id: "sea", name: "Sea green", color: "#2e8b75" },
  { id: "olive", name: "Olive green", color: "#6b7d2a" },
  { id: "mustard", name: "Mustard", color: "#c9971c" },
  { id: "terracotta", name: "Terracotta", color: "#c2562f" },
  { id: "plum", name: "Plum", color: "#8e44ad" },
  { id: "graphite", name: "Graphite", color: "#5b6470" },
];

function getThemeMode() {
  try {
    const mode = localStorage.getItem(THEME_KEY);
    return THEME_ORDER.includes(mode) ? mode : "system";
  } catch (e) {
    return "system";
  }
}

function getAccent() {
  try {
    const a = localStorage.getItem(ACCENT_KEY);
    return ACCENTS.some((x) => x.id === a) ? a : "blue";
  } catch (e) {
    return "blue";
  }
}

function applyTheme(mode) {
  if (mode === "light" || mode === "dark") {
    document.documentElement.dataset.theme = mode;
  } else {
    delete document.documentElement.dataset.theme;
  }
  document.querySelectorAll(".appearance-open .ic").forEach((el) => {
    el.innerHTML = icon(THEME_ICONS[mode]);
  });
  document.querySelectorAll("#mode-seg [data-mode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mode === mode);
  });
  if (window.nexapass && window.nexapass.setTheme) {
    window.nexapass.setTheme(mode);
  }
}

function applyAccent(id) {
  document.documentElement.dataset.accent = id;
  document.querySelectorAll("#accent-swatches .swatch").forEach((b) => {
    b.classList.toggle("active", b.dataset.accent === id);
    b.setAttribute("aria-checked", b.dataset.accent === id ? "true" : "false");
  });
}

const appearancePop = document.getElementById("appearance-pop");
const swatchWrap = document.getElementById("accent-swatches");
ACCENTS.forEach((a) => {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "swatch";
  b.dataset.accent = a.id;
  b.title = a.name;
  b.setAttribute("role", "radio");
  b.setAttribute("aria-label", a.name);
  b.style.setProperty("--sw", a.color);
  b.addEventListener("click", () => {
    try {
      localStorage.setItem(ACCENT_KEY, a.id);
    } catch (e) {}
    applyAccent(a.id);
  });
  swatchWrap.appendChild(b);
});

document.querySelectorAll("#mode-seg [data-mode]").forEach((b) => {
  b.addEventListener("click", () => {
    try {
      localStorage.setItem(THEME_KEY, b.dataset.mode);
    } catch (e) {}
    applyTheme(b.dataset.mode);
  });
});

function openAppearance(anchor) {
  const r = anchor.getBoundingClientRect();
  appearancePop.classList.remove("hidden");
  const w = appearancePop.offsetWidth;
  appearancePop.style.top = `${r.bottom + 8}px`;
  appearancePop.style.left = `${Math.max(8, Math.min(window.innerWidth - w - 8, r.right - w))}px`;
}

function closeAppearance() {
  appearancePop.classList.add("hidden");
}

document.querySelectorAll(".appearance-open").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (appearancePop.classList.contains("hidden")) openAppearance(btn);
    else closeAppearance();
  });
});
document.addEventListener("mousedown", (e) => {
  if (!appearancePop.classList.contains("hidden") && !appearancePop.contains(e.target) &&
      !e.target.closest(".appearance-open")) {
    closeAppearance();
  }
});
window.addEventListener("resize", closeAppearance);

applyTheme(getThemeMode());
applyAccent(getAccent());

// ---------------------------------------------------------------
// Resizable columns (sidebar and entries list)
// ---------------------------------------------------------------

const LAYOUT_KEY = "nexapass-layout";
const LAYOUT_DEFAULTS = { sidebar: 230, list: 520 };
const LAYOUT_LIMITS = { sidebar: [170, 380], list: [280, 1400] };
const DETAIL_MIN = 320;
const appBody = document.querySelector(".app-body");

function loadLayout() {
  try {
    return { ...LAYOUT_DEFAULTS, ...JSON.parse(localStorage.getItem(LAYOUT_KEY) || "{}") };
  } catch (e) {
    return { ...LAYOUT_DEFAULTS };
  }
}

let layout = loadLayout();

function clampLayout() {
  const total = appBody.clientWidth || window.innerWidth;
  const [smin, smax] = LAYOUT_LIMITS.sidebar;
  layout.sidebar = Math.round(Math.min(smax, Math.max(smin, layout.sidebar)));
  const [lmin, lmax] = LAYOUT_LIMITS.list;
  const room = total - layout.sidebar - DETAIL_MIN - 12;
  layout.list = Math.round(Math.min(lmax, Math.max(lmin, Math.min(layout.list, room))));
}

function applyLayout() {
  clampLayout();
  appBody.style.setProperty("--sidebar-width", `${layout.sidebar}px`);
  appBody.style.setProperty("--list-width", `${layout.list}px`);
  document.querySelectorAll(".resizer").forEach((r) => {
    r.setAttribute("aria-valuenow", String(layout[r.dataset.resize]));
  });
}

function saveLayout() {
  try {
    localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
  } catch (e) {}
}

document.querySelectorAll(".resizer").forEach((handle) => {
  const key = handle.dataset.resize;
  handle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    const startX = e.clientX;
    const startW = layout[key];
    document.body.classList.add("resizing");
    handle.classList.add("active");
    const move = (ev) => {
      layout[key] = startW + (ev.clientX - startX);
      applyLayout();
    };
    const up = () => {
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", up);
      handle.removeEventListener("pointercancel", up);
      document.body.classList.remove("resizing");
      handle.classList.remove("active");
      saveLayout();
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", up);
    handle.addEventListener("pointercancel", up);
  });
  handle.addEventListener("dblclick", () => {
    layout[key] = LAYOUT_DEFAULTS[key];
    applyLayout();
    saveLayout();
  });
  handle.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    layout[key] += (e.key === "ArrowRight" ? 1 : -1) * (e.shiftKey ? 40 : 10);
    applyLayout();
    saveLayout();
  });
});

window.addEventListener("resize", applyLayout);
applyLayout();

// ---------------------------------------------------------------
// Sorting and keyboard navigation in the entries table
// ---------------------------------------------------------------

document.querySelectorAll("#entries-header [data-sort]").forEach((col) => {
  col.addEventListener("click", () => {
    const key = col.dataset.sort;
    sortState = { key, dir: sortState.key === key ? -sortState.dir : key === "updatedAt" ? -1 : 1 };
    try {
      localStorage.setItem("nexapass-sort", JSON.stringify(sortState));
    } catch (e) {}
    renderEntries();
  });
});

document.getElementById("search-kbd").textContent = `${MOD_LABEL}F`;

// ---------------------------------------------------------------
// About dialog
// ---------------------------------------------------------------

const aboutModal = document.getElementById("about-modal");
const aboutMain = document.getElementById("about-main");
const aboutLicenses = document.getElementById("about-licenses");
const aboutVersion = document.getElementById("about-version");
const aboutInfo = document.getElementById("about-info");

function aboutInfoText() {
  const info = (window.nexapass && window.nexapass.info) || null;
  if (info) {
    return [
      `NexaPass ${info.appVersion}`,
      `Electron ${info.electron} · Chromium ${info.chrome.split(".").slice(0, 2).join(".")}`,
      info.os,
    ].join("\n");
  }
  const ua = navigator.userAgent;
  const chrome = (ua.match(/Chrom(?:e|ium)\/([\d.]+)/) || [])[1];
  return [
    "NexaPass (web)",
    chrome ? `Browser: Chromium ${chrome}` : `Browser: ${ua}`,
    navigator.platform || "",
  ]
    .filter(Boolean)
    .join("\n");
}

function openAbout() {
  const info = (window.nexapass && window.nexapass.info) || null;
  aboutVersion.textContent = info ? `Version ${info.appVersion}` : "Web version";
  aboutInfo.textContent = aboutInfoText();
  aboutMain.classList.remove("hidden");
  aboutLicenses.classList.add("hidden");
  aboutModal.classList.remove("hidden");
}

function closeAbout() {
  aboutModal.classList.add("hidden");
}

document.querySelectorAll(".about-open").forEach((btn) => {
  btn.addEventListener("click", openAbout);
});
aboutModal.querySelectorAll("[data-about-close]").forEach((el) => {
  el.addEventListener("click", closeAbout);
});
document.getElementById("about-licenses-btn").addEventListener("click", () => {
  aboutMain.classList.add("hidden");
  aboutLicenses.classList.remove("hidden");
});
document.getElementById("about-licenses-back").addEventListener("click", () => {
  aboutLicenses.classList.add("hidden");
  aboutMain.classList.remove("hidden");
});
document.getElementById("about-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(aboutInfoText());
    showToast("Version info copied", "success");
  } catch (err) {
    showToast("Could not copy version info", "error");
  }
});

if (window.nexapass && window.nexapass.onShowAbout) {
  window.nexapass.onShowAbout(openAbout);
}

// Check for Updates (desktop app only); the main process does the work.
const desktopUpdates = (window.nexapass && window.nexapass.updates) || null;
if (desktopUpdates) {
  const updateBtn = document.getElementById("about-update-btn");
  const updateText = document.getElementById("about-update-text");
  let updateAction = "run";
  const showUpdate = (state) => {
    updateAction = state.action;
    updateBtn.textContent = state.button;
    updateText.textContent = state.text;
    updateText.classList.toggle("error", state.status === "error");
  };
  updateBtn.addEventListener("click", () => desktopUpdates.act(updateAction));
  desktopUpdates.onState(showUpdate);
  desktopUpdates.get().then(showUpdate);
  document.getElementById("about-update").classList.remove("hidden");
}

// ---------------------------------------------------------------
// Init
// ---------------------------------------------------------------

applyShortcutHints();
loadVaultLocation().then(checkVaultExists);
