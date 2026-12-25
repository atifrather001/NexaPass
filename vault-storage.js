/**
 * NexaPass - vault file storage (Electron main process).
 *
 * By default the encrypted vault lives in the app's own IndexedDB. Users can
 * instead keep it as a single encrypted file, `NexaPass.vault`, in a folder
 * they choose (typically one synced by OneDrive, iCloud Drive, Google Drive
 * or Dropbox). Only ciphertext is ever written here: encryption and
 * decryption stay in the renderer with the master password.
 *
 * The renderer can only ever read/write that one file name inside the folder
 * the user picked; it cannot address arbitrary paths.
 */

const { app, dialog, ipcMain, BrowserWindow, shell } = require("electron");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");
const { execFile } = require("node:child_process");

const VAULT_FILE = "NexaPass.vault";
const FILE_FORMAT = "nexapass-vault";

function configPath() {
  return path.join(app.getPath("userData"), "storage.json");
}

function readConfig() {
  try {
    const cfg = JSON.parse(fs.readFileSync(configPath(), "utf8"));
    if (cfg && cfg.mode === "folder" && typeof cfg.folder === "string") {
      return { mode: "folder", folder: cfg.folder, hadVault: !!cfg.hadVault };
    }
  } catch (e) {
    // missing or unreadable: fall back to local storage
  }
  return { mode: "local", folder: null };
}

function writeConfig(cfg) {
  fs.mkdirSync(path.dirname(configPath()), { recursive: true });
  fs.writeFileSync(configPath(), JSON.stringify(cfg, null, 2));
}

/**
 * Remember that this folder has held a vault. If the file later goes missing
 * (still syncing, moved), we must not offer to create a blank one in its place.
 */
function rememberVault(folder) {
  const cfg = readConfig();
  if (cfg.mode === "folder" && cfg.folder === folder && !cfg.hadVault) {
    writeConfig({ ...cfg, hadVault: true });
  }
}

function vaultPath(folder) {
  return path.join(folder, VAULT_FILE);
}

function isDir(p) {
  try {
    return fs.statSync(p).isDirectory();
  } catch (e) {
    return false;
  }
}

/** Name the cloud service a folder belongs to, for display only. */
function providerFor(folder) {
  const f = (folder || "").toLowerCase();
  if (f.includes("onedrive")) return "OneDrive";
  if (f.includes("com~apple~clouddocs") || f.includes("iclouddrive")) return "iCloud Drive";
  if (f.includes("googledrive") || f.includes("google drive") || f.includes("my drive")) return "Google Drive";
  if (f.includes("dropbox")) return "Dropbox";
  if (f.includes("protondrive")) return "Proton Drive";
  return null;
}

/** Find cloud-synced folders installed on this computer. */
function detectCloudFolders() {
  const home = os.homedir();
  const found = [];
  const add = (provider, folder) => {
    if (folder && isDir(folder) && !found.some((c) => c.folder === folder)) {
      found.push({ provider, folder });
    }
  };

  if (process.platform === "darwin") {
    const cloudStorage = path.join(home, "Library", "CloudStorage");
    let entries = [];
    try {
      entries = fs.readdirSync(cloudStorage);
    } catch (e) {}
    for (const name of entries) {
      const full = path.join(cloudStorage, name);
      if (name.startsWith("OneDrive")) {
        const label = name.replace(/^OneDrive-?/, "");
        add(label && label !== "Personal" ? `OneDrive (${label})` : "OneDrive", full);
      } else if (name.startsWith("GoogleDrive")) {
        const myDrive = path.join(full, "My Drive");
        add("Google Drive", isDir(myDrive) ? myDrive : full);
      } else if (name.startsWith("Dropbox")) {
        add("Dropbox", full);
      } else if (name.startsWith("ProtonDrive")) {
        add("Proton Drive", full);
      } else if (name.startsWith("Box")) {
        add("Box", full);
      }
    }
    add("iCloud Drive", path.join(home, "Library", "Mobile Documents", "com~apple~CloudDocs"));
    add("Dropbox", path.join(home, "Dropbox"));
  } else if (process.platform === "win32") {
    add("OneDrive", process.env.OneDriveConsumer);
    add("OneDrive", process.env.OneDrive);
    if (process.env.OneDriveCommercial) {
      add("OneDrive (work or school)", process.env.OneDriveCommercial);
    }
    add("iCloud Drive", path.join(home, "iCloudDrive"));
    add("Dropbox", path.join(home, "Dropbox"));
    for (const letter of "DEFGHIJKLMNOPQRSTUVWXYZ") {
      const myDrive = `${letter}:\\My Drive`;
      if (fs.existsSync(myDrive)) {
        add("Google Drive", myDrive);
        break;
      }
    }
    add("Google Drive", path.join(home, "Google Drive", "My Drive"));
  } else {
    add("Dropbox", path.join(home, "Dropbox"));
  }

  return found.map((c) => ({
    provider: c.provider,
    root: c.folder,
    folder: path.join(c.folder, "NexaPass"),
    hasVault: fs.existsSync(vaultPath(path.join(c.folder, "NexaPass"))),
  }));
}

function describe(cfg) {
  if (cfg.mode !== "folder") {
    return { mode: "local", folder: null, file: null, provider: null, exists: null };
  }
  const file = vaultPath(cfg.folder);
  return {
    mode: "folder",
    folder: cfg.folder,
    file,
    provider: providerFor(cfg.folder),
    folderMissing: !isDir(cfg.folder),
    exists: fs.existsSync(file),
  };
}

/** iCloud may evict a file to a ".name.icloud" placeholder; ask it back. */
function icloudPlaceholder(folder) {
  const placeholder = path.join(folder, `.${VAULT_FILE}.icloud`);
  if (process.platform === "darwin" && fs.existsSync(placeholder)) {
    execFile("brctl", ["download", vaultPath(folder)], () => {});
    return true;
  }
  return false;
}

async function readVaultFile(folder) {
  const file = vaultPath(folder);
  let raw;
  let stat;
  try {
    // Stat first: if the file changes while we read it, the old timestamp makes
    // the next check notice.
    stat = await fsp.stat(file);
    raw = await fsp.readFile(file, "utf8");
  } catch (err) {
    if (err.code === "ENOENT") {
      if (icloudPlaceholder(folder)) {
        return { error: "iCloud is still downloading your vault. Try again in a moment." };
      }
      // A detected cloud folder may not have its NexaPass subfolder yet: that is
      // fine, writing creates it.
      if (!isDir(folder) && !isDir(path.dirname(folder))) {
        return { error: `The vault folder is not available: ${folder}` };
      }
      const cfg = readConfig();
      if (cfg.folder === folder && cfg.hadVault) {
        return {
          error:
            `${VAULT_FILE} is missing from ${folder}. It may still be syncing. ` +
            "If you moved it, use Change to choose its new folder.",
        };
      }
      return { data: null };
    }
    return { error: `Could not read the vault file: ${err.message}` };
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || parsed.format !== FILE_FORMAT || typeof parsed.data !== "string") {
      return { error: "That file is not a NexaPass vault." };
    }
    rememberVault(folder);
    return { data: parsed.data, mtimeMs: stat.mtimeMs };
  } catch (e) {
    return { error: "The vault file is damaged or incomplete (it may still be syncing)." };
  }
}

/** Sync clients and virus scanners briefly lock files on Windows: retry. */
async function renameWithRetry(from, to) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await fsp.rename(from, to);
    } catch (err) {
      if (attempt >= 5 || !["EPERM", "EBUSY", "EACCES"].includes(err.code)) {
        await fsp.rm(from, { force: true }).catch(() => {});
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, 100 * (attempt + 1)));
    }
  }
}

/**
 * Write the vault file. Unless `force` is set this refuses to replace a file
 * that differs from the one the caller last read (`expectedMtime`), or any
 * existing file when the caller has not read one (`expectedMtime` is null).
 */
async function writeVaultFile(folder, data, expectedMtime, force) {
  const file = vaultPath(folder);
  await fsp.mkdir(folder, { recursive: true });

  if (!force) {
    if (icloudPlaceholder(folder)) return { conflict: true };
    try {
      const stat = await fsp.stat(file);
      if (expectedMtime == null || Math.abs(stat.mtimeMs - expectedMtime) > 1) {
        return { conflict: true };
      }
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
      // no file there (new vault, or it vanished): write it
    }
  }

  const payload = JSON.stringify(
    { format: FILE_FORMAT, version: 1, updatedAt: new Date().toISOString(), data },
    null,
    2
  );
  // Write to a temp file then rename, so a sync client never sees half a vault.
  const tmp = path.join(folder, `.${VAULT_FILE}.${process.pid}.tmp`);
  await fsp.writeFile(tmp, payload, "utf8");
  await renameWithRetry(tmp, file);
  rememberVault(folder);
  const stat = await fsp.stat(file);
  return { ok: true, mtimeMs: stat.mtimeMs };
}

async function backupVaultFile(folder) {
  const file = vaultPath(folder);
  if (!fs.existsSync(file)) return null;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const backup = path.join(folder, `NexaPass-backup-${stamp}.vault`);
  await fsp.copyFile(file, backup);
  return backup;
}

function registerVaultStorage() {
  ipcMain.handle("vault:get-location", () => describe(readConfig()));

  ipcMain.handle("vault:detect-folders", () => detectCloudFolders());

  ipcMain.handle("vault:choose-folder", async (event) => {
    const win = BrowserWindow.fromWebContents(event.sender);
    const cfg = readConfig();
    const result = await dialog.showOpenDialog(win, {
      title: "Choose a folder for your NexaPass vault",
      buttonLabel: "Use This Folder",
      defaultPath: cfg.folder || os.homedir(),
      properties: ["openDirectory", "createDirectory", "promptToCreate"],
    });
    if (result.canceled || !result.filePaths[0]) return null;
    let folder = result.filePaths[0];
    // Picked the cloud folder itself while the vault sits in its NexaPass folder.
    const nested = path.join(folder, "NexaPass");
    if (!fs.existsSync(vaultPath(folder)) && fs.existsSync(vaultPath(nested))) folder = nested;
    return { folder, provider: providerFor(folder), hasVault: fs.existsSync(vaultPath(folder)) };
  });

  ipcMain.handle("vault:read", async (_event, target) => {
    const folder = target && target.folder ? target.folder : readConfig().folder;
    if (!folder || !path.isAbsolute(folder)) return { error: "No vault folder is set." };
    return readVaultFile(folder);
  });

  ipcMain.handle("vault:stat", async () => {
    const { folder } = readConfig();
    if (!folder) return { mtimeMs: null };
    try {
      return { mtimeMs: (await fsp.stat(vaultPath(folder))).mtimeMs };
    } catch (err) {
      return { mtimeMs: null };
    }
  });

  ipcMain.handle("vault:write", async (_event, args) => {
    const cfg = readConfig();
    const folder = args && args.folder ? args.folder : cfg.folder;
    if (!folder || !path.isAbsolute(folder) || typeof args.data !== "string") {
      return { error: "No vault folder is set." };
    }
    try {
      return await writeVaultFile(folder, args.data, args.expectedMtime, !!args.force);
    } catch (err) {
      return { error: `Could not save the vault file: ${err.message}` };
    }
  });

  ipcMain.handle("vault:backup", async (_event, folder) => {
    if (typeof folder !== "string" || !path.isAbsolute(folder)) return { error: "Invalid folder." };
    try {
      return { backup: await backupVaultFile(folder) };
    } catch (err) {
      return { error: err.message };
    }
  });

  ipcMain.handle("vault:set-location", (_event, loc) => {
    if (loc && loc.mode === "folder") {
      if (typeof loc.folder !== "string" || !path.isAbsolute(loc.folder)) {
        return { error: "Invalid folder." };
      }
      fs.mkdirSync(loc.folder, { recursive: true });
      writeConfig({
        mode: "folder",
        folder: loc.folder,
        hadVault: fs.existsSync(vaultPath(loc.folder)),
      });
    } else {
      writeConfig({ mode: "local" });
    }
    return describe(readConfig());
  });

  ipcMain.handle("vault:reveal", () => {
    const cfg = readConfig();
    if (cfg.mode === "folder") {
      const file = vaultPath(cfg.folder);
      if (fs.existsSync(file)) shell.showItemInFolder(file);
      else shell.openPath(cfg.folder);
    }
  });
}

module.exports = { registerVaultStorage };
