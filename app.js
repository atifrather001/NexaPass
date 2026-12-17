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
let vaultFileMtime = null; // mtime of the vault file when we last read/wrote it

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

/** Returns the stored ciphertext for the current location, or undefined. */
async function readStoredVault() {
  if (vaultLocation.mode === "folder") {
    const result = await desktopVault.read();
    if (result.error) throw new Error(result.error);
    vaultFileMtime = result.data ? result.mtimeMs : null;
    return result.data || undefined;
  }
  return readVaultFromDb();
}

async function writeStoredVault(ciphertextBase64, { force = false } = {}) {
  if (vaultLocation.mode === "folder") {
    const result = await desktopVault.write({
      data: ciphertextBase64,
      expectedMtime: vaultFileMtime,
      force,
    });
    if (result.error) throw new Error(result.error);
    if (result.conflict) {
      const err = new Error("The vault file was changed on another device.");
      err.conflict = true;
      throw err;
    }
    vaultFileMtime = result.mtimeMs;
    return;
  }
  return writeVaultToDb(ciphertextBase64);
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

async function checkVaultExists() {
  try {
    const stored = await readStoredVault();
    state.vaultExists = !!stored;
    if (stored) {
      vaultHint.textContent = "Existing vault found — enter your master password.";
      unlockBtn.textContent = "Unlock Vault";
    } else {
      vaultHint.textContent =
        "No vault found yet — choose a master password to create a new vault.";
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

  unlockBtn.disabled = true;
  unlockBtn.textContent = "Unlocking…";

  try {
    const stored = await readStoredVault();

    let vault;
    if (!stored) {
      // First-time setup: create an empty vault with this password.
      vault = { version: 1, entries: [] };
      const encrypted = await encryptVault(JSON.stringify(vault), password);
      await writeStoredVault(encrypted);
      state.vaultExists = true;
    } else {
      let plaintext;
      try {
        plaintext = await decryptVault(stored, password);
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
    unlockBtn.textContent = state.vaultExists ? "Unlock Vault" : "Create Vault";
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

async function saveVault() {
  if (!state.isUnlocked || !state.masterPassword) return;
  const encrypted = await encryptVault(
    JSON.stringify(state.vault),
    state.masterPassword
  );
  try {
    await writeStoredVault(encrypted);
  } catch (err) {
    if (!err.conflict) throw err;
    const choice = await askChoice(
      "Vault changed on another device",
      "Your vault file was updated from another computer after you unlocked it here. " +
        "You can keep this computer's version (the other version is saved as a backup " +
        "file next to it), or lock and reload the latest version (the change you just " +
        "made here is not saved).",
      [
        { id: "reload", label: "Lock and reload" },
        { id: "overwrite", label: "Keep this version", primary: true },
      ],
      { cancel: false }
    );
    if (choice === "overwrite") {
      await desktopVault.backup(vaultLocation.folder);
      await writeStoredVault(encrypted, { force: true });
    } else {
      await lockVault();
      await applyShortcutHints();
loadVaultLocation().then(checkVaultExists);
      showToast("Vault locked. Unlock it to load the latest version.", "info");
      const reloadErr = new Error("Locked to reload the latest vault");
      reloadErr.handled = true;
      throw reloadErr;
    }
  }
  resetAutoLock();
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

function renderEntries() {
  const filtered = filterEntries();
  entriesContainer.innerHTML = "";
  entryCount.textContent = `${filtered.length} entr${
    filtered.length === 1 ? "y" : "ies"
  }`;

  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    const hasAny = state.vault.entries.length > 0;
    empty.innerHTML = `
      <h3>${hasAny ? "No matching entries" : "Your vault is empty"}</h3>
      <p>${
        hasAny
          ? "Try a different search or group."
          : 'Click "+ Add Entry" to save your first password.'
      }</p>
    `;
    entriesContainer.appendChild(empty);
    return;
  }

  filtered.forEach((entry) => {
    const li = document.createElement("li");
    li.className = `entry-item${
      state.selectedEntryId === entry.id ? " selected" : ""
    }`;
    li.dataset.id = entry.id;

    li.innerHTML = `
      <div class="entry-icon" style="background:${categoryColor(
        entry.category
      )}22; color:${categoryColor(entry.category)};">
        ${entryIconFor(entry.category)}
      </div>
      <div class="entry-info">
        <div class="entry-title">${
          entry.favorite ? '<span class="fav-star">★</span> ' : ""
        }${escapeHtml(entry.title)}</div>
        <div class="entry-meta">
          ${escapeHtml(categoryLabel(entry.category))} • ${
      entry.username ? escapeHtml(entry.username) : "No username"
    }
        </div>
      </div>
    `;

    li.addEventListener("click", () => selectEntry(entry.id));
    entriesContainer.appendChild(li);
  });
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
  detailCategory.textContent = categoryLabel(entry.category);
  detailNotes.textContent = entry.notes || "";

  // Favorite state
  favoriteToggleBtn.textContent = entry.favorite ? "★" : "☆";
  favoriteToggleBtn.classList.toggle("active", !!entry.favorite);

  // Only show copy buttons when there is something to copy
  copyUsernameBtn.classList.toggle("hidden", !entry.username);
  copyUrlBtn.classList.toggle("hidden", !entry.url);

  // Website link
  const url = (entry.url || "").trim();
  detailUrl.textContent = url;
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
  toggleFieldPasswordBtn.querySelector("span").textContent = "👁️";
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
  toggleFieldPasswordBtn.querySelector("span").textContent = "🙈";
  updatePasswordStrength(pw);
  showToast(`Generated a ${length}-character password`, "success");
});

toggleFieldPasswordBtn.addEventListener("click", () => {
  state.fieldPasswordVisible = !state.fieldPasswordVisible;
  fieldPassword.type = state.fieldPasswordVisible ? "text" : "password";
  toggleFieldPasswordBtn.querySelector("span").textContent = state.fieldPasswordVisible
    ? "🙈"
    : "👁️";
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
  const modalOpen = !entryModal.classList.contains("hidden");
  if (!modalOpen && handleCopyShortcut(e)) return;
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
    const result = await desktopVault.write({ folder: loc.folder, data, force: true });
    if (result.error) throw new Error(result.error);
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
      const choice = await askChoice(
        "A vault is already there",
        `${targetName} already has a NexaPass vault. You can switch to that vault ` +
          "(it opens with its own master password, and your current vault is left " +
          "where it is), or replace it with your current vault (the old one is kept " +
          "as a backup file when it is in a folder).",
        [
          { id: "replace", label: "Replace with my vault", danger: true },
          { id: "use", label: "Use that vault", primary: true },
        ]
      );
      if (!choice) return;
      if (choice === "replace") {
        if (target.mode === "folder") await desktopVault.backup(target.folder);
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
    vaultFileMtime = null;
    renderVaultLocation();

    if (state.isUnlocked && !keepsCurrentVault) {
      await lockVault();
      showToast(`Switched to the vault in ${targetName}. Unlock it with its master password.`, "info");
    } else if (state.isUnlocked) {
      await readStoredVault(); // remember the file's timestamp for conflict checks
    } else if (!keepsCurrentVault || !source) {
      showToast(`Vault location: ${targetName}`, "info");
    }
    await applyShortcutHints();
loadVaultLocation().then(checkVaultExists);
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
const THEME_ORDER = ["system", "light", "dark"];
const THEME_LABELS = {
  system: "◐ System",
  light: "☀ Light",
  dark: "☾ Dark",
};
const themeToggles = document.querySelectorAll(".theme-toggle");

function getThemeMode() {
  try {
    const mode = localStorage.getItem(THEME_KEY);
    return THEME_ORDER.includes(mode) ? mode : "system";
  } catch (e) {
    return "system";
  }
}

function applyTheme(mode) {
  if (mode === "light" || mode === "dark") {
    document.documentElement.dataset.theme = mode;
  } else {
    delete document.documentElement.dataset.theme;
  }
  themeToggles.forEach((btn) => {
    btn.textContent = THEME_LABELS[mode];
    btn.title = `Appearance: ${mode} (click to change)`;
  });
  if (window.nexapass && window.nexapass.setTheme) {
    window.nexapass.setTheme(mode);
  }
}

themeToggles.forEach((btn) => {
  btn.addEventListener("click", () => {
    const current = getThemeMode();
    const next = THEME_ORDER[(THEME_ORDER.indexOf(current) + 1) % THEME_ORDER.length];
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (e) {}
    applyTheme(next);
    showToast(`Appearance: ${next === "system" ? "follow system" : next}`, "info");
  });
});

applyTheme(getThemeMode());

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

// ---------------------------------------------------------------
// Init
// ---------------------------------------------------------------

applyShortcutHints();
loadVaultLocation().then(checkVaultExists);
