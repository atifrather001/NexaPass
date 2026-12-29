# NexaPass

**[Download NexaPass](https://atifrather001.github.io/NexaPass/)**

![NexaPass](docs/screens/app.png)

NexaPass is a free, open source, offline password manager for **Mac**, **Windows**
and the **browser**, in the spirit of KeePass. Your passwords stay in one vault
encrypted with AES-256-GCM on your own computer, or in a synced folder you
choose. There is no account and no NexaPass server.

## Download installers

Prebuilt installers for Windows and macOS are attached to
[GitHub Releases](https://github.com/atifrather001/NexaPass/releases/latest):

| Platform | File |
|----------|------|
| Windows (installer) | `NexaPass-1.5.0-win-x64-setup.exe` |
| Windows (portable) | `NexaPass-1.5.0-win-x64-portable.exe` |
| macOS (Apple Silicon) | `NexaPass-1.5.0-mac-arm64.dmg` |
| macOS (Intel) | `NexaPass-1.5.0-mac-x64.dmg` |

Builds are unsigned, so you may need to allow them past SmartScreen (Windows)
or Gatekeeper (macOS) — see [Code signing](#code-signing).

## Updating

From version 1.5.0, click **Check for Updates** in **About** or in the app menu (*NexaPass* on macOS,
*Help* on Windows). If there's a newer release, NexaPass downloads the right
installer for your computer into Downloads, checks it against the checksum
GitHub publishes, and opens it. Quit NexaPass and finish the install as usual.
Older versions don't have the button, so download 1.5.0 or later once by hand.

## Features

- Master-password vault (first run creates the vault; later runs unlock it)
- AES-256-GCM encryption with PBKDF2-SHA256 key derivation (200,000 iterations)
- Entries with title, username, password, website, category and notes
- Groups/categories (Web, Email, Banking, Social, Other) and favorites (★)
- Live search
- One-click copy for password / username / website (clipboard auto-clears after 30 s)
- Keyboard shortcuts on the selected entry: **⌘B / Ctrl+B** copies the username,
  **⌘C / Ctrl+C** copies the password (normal copy still works in text fields
  or when text is selected)
- **Vault location** (desktop app): keep the vault on this device, or as one
  encrypted `NexaPass.vault` file in a folder synced by OneDrive, iCloud Drive,
  Google Drive, Dropbox or Proton Drive (detected automatically), or any folder
  you choose. Moving between locations copies the encrypted vault. If a folder
  already has a vault, NexaPass opens it and never replaces it.
- **Live updates between computers**: when several computers use the same vault
  file, changes appear in the open app within a few seconds of the file syncing.
  Changes made on two computers at once are merged; if both edited the same
  entry, the older edit is kept as a separate "(other version)" entry.
- Cryptographically secure password generator (`crypto.getRandomValues`) with
  length selector and strength meter
- Auto-lock after 5 minutes of inactivity; manual lock
- JSON export / import for encrypted-vault backups and moving between devices
- KeePass-style main window: group sidebar with counts, a sortable entry table
  (Title, Username, Website, Modified) and a details pane. Drag the dividers to
  resize the sidebar and entry list (double-click a divider to reset)
- Light and dark appearance (follows the system by default) and color themes:
  classic blue, sky blue, sea green, olive green, mustard, terracotta, plum and
  graphite — choose them from **Theme** in the toolbar
- Keyboard: ⌘/Ctrl+F search, ⌘/Ctrl+N new entry, ↑/↓ move through entries,
  Enter to edit
- About dialog (toolbar, or *NexaPass → About NexaPass* on macOS / *Help →
  About NexaPass* on Windows) with version info you can copy for bug reports
- Same codebase runs as a desktop app (Electron) and directly in a browser

## Run in the browser

Open `index.html` in any modern browser (Edge, Chrome, Firefox, Safari).

> The browser version stores its vault in that browser's IndexedDB for the
> `file://` origin. For day-to-day use, prefer the desktop app, which has its
> own dedicated encrypted store.

## Run as a desktop app (development)

Requires Node.js 20+.

```bash
npm install
npm start
```

## Build installers

| Platform | Command (run on that OS) | Output in `release/` |
|----------|--------------------------|----------------------|
| Windows  | `npm run dist:win`       | NSIS installer `.exe` + portable `.exe` |
| macOS    | `npm run dist:mac`       | `.dmg` and `.zip` (x64 + arm64) |
| Linux    | `npm run dist:linux`     | `.AppImage` |

The GitHub Actions workflow (`.github/workflows/build.yml`) builds **both
Windows and macOS** on every push to `main` (and on manual dispatch). Download
the artifacts from the repository's **Actions** tab.

### macOS: "Apple could not verify NexaPass is free of malware" / app won't open

This is Gatekeeper reacting to an **unsigned and not notarized** build — it is
not a malware detection. You have two options:

**Option A — allow it (no rebuild needed)**

1. Open the `.dmg` and drag **NexaPass** into **Applications**.
2. Try to open the app. When macOS shows the warning, click **Done**.
3. Open **System Settings → Privacy & Security**, scroll to **Security**, click
   **Open Anyway**, authenticate with Touch ID / password, then click
   **Open Anyway** again.
4. If macOS says the app is *damaged*, or the **Open Anyway** button does not
   appear, run this in **Terminal** and then open the app normally:

   ```bash
   xattr -dr com.apple.quarantine /Applications/NexaPass.app
   ```

**Option B — build it locally on your Mac (no Gatekeeper warning)**

Apps built locally are not quarantined. Requires Node.js 20+:

```bash
git clone https://github.com/atifrather001/NexaPass.git
cd NexaPass
npm install
npm run dist:mac
open release/mac-arm64/NexaPass.app   # Apple Silicon (Mac Studio)
# open release/mac-x64/NexaPass.app    # Intel Mac
```

Or just run it in development mode with `npm start`.

> Why this happens: Apple only removes the warning for apps signed with a
> **Developer ID Application** certificate and **notarized** by Apple, which
> requires a paid Apple Developer Program membership ($99/year). To fix it for
> all users, add the certificate (`.p12` + password), Apple ID, app-specific
> password, and team ID as repository secrets, then enable electron-builder's
> `mac.notarize`.

### Windows: SmartScreen warning

The Windows build is also unsigned. If SmartScreen appears, choose
**More info → Run anyway**. To remove it for everyone, provide a Windows
code-signing certificate (`.pfx` + password) as repository secrets.

## Where the vault is stored

- **On this device** (default): inside the app's own storage —
  `~/Library/Application Support/NexaPass/` on macOS,
  `%APPDATA%\NexaPass\` on Windows.
- **In a folder**: choose *Change location…* at the bottom of the sidebar (or
  *Change* on the unlock screen). The vault is written to
  `<folder>/NexaPass.vault`; your master password and the decrypted data never
  leave the computer. Point every computer at the same synced folder to share
  one vault.

## Moving a vault between devices

1. Unlock the vault and click **Export** — this downloads a JSON backup.
2. On the other device, unlock/create a vault and click **Import**.

The exported JSON is the **decrypted** vault, so keep it somewhere safe and
delete it after importing.

## Security model

- Vault data is encrypted with **AES-256-GCM** (Web Crypto API).
- The key is derived from the master password with **PBKDF2-SHA256**,
  200,000 iterations, with a random 16-byte salt and random 12-byte IV per save.
- The master password is never written to disk; it exists only in memory while
  the vault is unlocked.
- Locking (manual or auto-lock after 5 minutes) wipes the password and the
  decrypted entries from memory.
- Desktop app hardening: `nodeIntegration: false`, `contextIsolation: true`,
  `sandbox: true`, a strict Content-Security-Policy, a private
  `nexapass://` protocol serving only the three app files, and external links
  opened in the system browser.
- The app makes no network requests unless you click **Check for Updates**, which
  contacts GitHub. Nothing from your vault is sent.

## Limitations / roadmap ideas

- No recovery if the master password is forgotten (by design).
- No built-in cloud service (use a synced folder), browser autofill extension, or TOTP yet.
- No change-master-password screen yet.
- App icons live in `build/` (`icon.icns` for macOS, `icon.ico` for Windows,
  `icon.png` for Linux); the in-app logo is `assets/logo.png`.
- macOS builds are ad-hoc signed by `scripts/adhoc-sign.js` so they launch on
  Apple silicon without a Developer ID certificate.

## Project structure

```
main.js              Electron main process (window, menu, nexapass:// protocol)
preload.js           Minimal bridge: version info, About menu, updates, theme, vault file
updates.js           Check for Updates: finds, downloads and verifies the installer
updates.html         The update window (with updatesPreload.js)
installers.js        Installer file names in a release (match package.json)
vault-storage.js     Main-process storage of the vault file in a chosen folder
vault-merge.js       Merges changes made on two computers (tests in test/)
index.html           App UI (incl. About dialog)
theme.js             Applies the saved light/dark and color choice before first paint
icons.js             Inline SVG icon set
style.css            Styles
app.js               Client-side logic (Web Crypto, IndexedDB, UI)
assets/logo.png      In-app logo
build/               App icons for the installers
scripts/             Build hooks (macOS ad-hoc signing)
package.json         Scripts + electron-builder configuration
.github/workflows/   CI: builds Windows + macOS artifacts
```

## License

[MIT](LICENSE)
