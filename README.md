# NexaPass

A cross-platform, offline password manager in the spirit of KeePass — for
**Windows**, **macOS**, and the **browser**. Your vault is encrypted with
AES-256-GCM and stored only on your own machine.

## Download installers

Prebuilt installers for Windows and macOS are attached to
[GitHub Releases](https://github.com/atifrather001/NexaPass/releases/latest):

| Platform | File |
|----------|------|
| Windows (installer) | `NexaPass-1.0.0-win-x64-setup.exe` |
| Windows (portable) | `NexaPass-1.0.0-win-x64-portable.exe` |
| macOS (Apple Silicon) | `NexaPass-1.0.0-mac-arm64.dmg` |
| macOS (Intel) | `NexaPass-1.0.0-mac-x64.dmg` |

Builds are unsigned, so you may need to allow them past SmartScreen (Windows)
or Gatekeeper (macOS) — see [Code signing](#code-signing).

## Features

- Master-password vault (first run creates the vault; later runs unlock it)
- AES-256-GCM encryption with PBKDF2-SHA256 key derivation (200,000 iterations)
- Entries with title, username, password, website, category and notes
- Groups/categories (Web, Email, Banking, Social, Other) and favorites (★)
- Live search
- One-click copy for password / username / website (clipboard auto-clears after 30 s)
- Cryptographically secure password generator (`crypto.getRandomValues`) with
  length selector and strength meter
- Auto-lock after 5 minutes of inactivity; manual lock
- JSON export / import for encrypted-vault backups and moving between devices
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

### Code signing

Builds are currently unsigned:

- **Windows**: SmartScreen may warn. Choose *More info → Run anyway*.
- **macOS**: Gatekeeper may block the app. Right-click the app → *Open*, or
  allow it under *System Settings → Privacy & Security → Open Anyway*.

To ship signed/notarized builds later, add a Windows code-signing certificate
and/or Apple Developer ID credentials as repository secrets and configure
electron-builder accordingly.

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
- No network requests are made by the app.

## Limitations / roadmap ideas

- No recovery if the master password is forgotten (by design).
- No cloud sync, browser autofill extension, or TOTP yet.
- No change-master-password screen yet.
- App icon is the default Electron icon; add `build/icon.ico` (Windows) and
  `build/icon.icns` (macOS) to brand the installers.

## Project structure

```
main.js              Electron main process (window + nexapass:// protocol)
index.html           App UI
style.css            Styles
app.js               Client-side logic (Web Crypto, IndexedDB, UI)
package.json         Scripts + electron-builder configuration
.github/workflows/   CI: builds Windows + macOS artifacts
```

## License

[MIT](LICENSE)
