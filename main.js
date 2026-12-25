/**
 * NexaPass - Electron main process (Windows, macOS, Linux)
 *
 * The UI is the same self-contained web app (index.html + app.js + style.css)
 * used in the browser. It is served over a private, secure custom protocol
 * (`nexapass://app/`) so Web Crypto and IndexedDB have a stable, trustworthy
 * origin and no network access is involved.
 *
 * Security posture:
 *  - nodeIntegration: false, contextIsolation: true, sandbox: true
 *  - Only a handful of known local files are served by the custom protocol
 *  - A minimal preload bridge exposes version info, the About menu and theme
 *  - External links open in the system browser, never inside the app
 */

const {
  app,
  BrowserWindow,
  protocol,
  net,
  shell,
  dialog,
  session,
  Menu,
  ipcMain,
  nativeTheme,
} = require("electron");
const os = require("node:os");
const { registerVaultStorage } = require("./vault-storage");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

// Keep development runs (`npm start`) away from the installed app's data.
if (!app.isPackaged) {
  app.setPath("userData", path.join(app.getPath("appData"), "NexaPass-Dev"));
}

const APP_SCHEME = "nexapass";
const APP_ORIGIN = `${APP_SCHEME}://app`;

const MIME_TYPES = {
  "index.html": "text/html; charset=utf-8",
  "style.css": "text/css; charset=utf-8",
  "app.js": "text/javascript; charset=utf-8",
  "vault-merge.js": "text/javascript; charset=utf-8",
  "theme.js": "text/javascript; charset=utf-8",
  "icons.js": "text/javascript; charset=utf-8",
  "assets/logo.png": "image/png",
};

const REPO_URL = "https://github.com/atifrather001/NexaPass";

function osLabel() {
  const arch = process.arch;
  if (process.platform === "darwin") {
    return `macOS ${process.getSystemVersion()} (${arch})`;
  }
  if (process.platform === "win32") {
    return `Windows ${os.release()} (${arch})`;
  }
  return `${os.type()} ${os.release()} (${arch})`;
}

function themeBackground() {
  return nativeTheme.shouldUseDarkColors ? "#0f141b" : "#f5f7fa";
}

const CSP =
  "default-src 'self' blob:; script-src 'self'; " +
  "style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
  "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'";

// Must be called before the app is ready.
protocol.registerSchemesAsPrivileged([
  {
    scheme: APP_SCHEME,
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      corsEnabled: true,
      stream: true,
    },
  },
]);

let mainWindow = null;

function registerAppProtocol() {
  protocol.handle(APP_SCHEME, async (request) => {
    try {
      const url = new URL(request.url);
      const name = decodeURIComponent(url.pathname).replace(/^\/+/, "");

      if (url.host !== "app" || !Object.prototype.hasOwnProperty.call(MIME_TYPES, name)) {
        return new Response("Not found", { status: 404 });
      }

      const fileUrl = pathToFileURL(path.join(__dirname, name)).toString();
      const response = await net.fetch(fileUrl);
      const headers = new Headers(response.headers);

      headers.set("Content-Type", MIME_TYPES[name]);
      headers.set("X-Content-Type-Options", "nosniff");
      if (name === "index.html") {
        headers.set("Content-Security-Policy", CSP);
      }

      return new Response(response.body, {
        status: response.status,
        headers,
      });
    } catch (err) {
      return new Response("Internal error", { status: 500 });
    }
  });
}

function registerDownloadHandler() {
  // Ask where to save exported vault files; cancel cleanly if dismissed.
  session.defaultSession.on("will-download", (event, item) => {
    const win = BrowserWindow.getFocusedWindow() || mainWindow;
    const suggested = path.join(app.getPath("downloads"), item.getFilename());
    const options = {
      defaultPath: suggested,
      filters: [{ name: "NexaPass backup", extensions: ["json"] }],
    };

    const savePath = win
      ? dialog.showSaveDialogSync(win, options)
      : dialog.showSaveDialogSync(options);

    if (savePath) {
      item.setSavePath(savePath);
    } else {
      item.cancel();
    }
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 960,
    minHeight: 600,
    title: "NexaPass",
    backgroundColor: themeBackground(),
    icon: path.join(__dirname, "assets", "logo.png"),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      additionalArguments: [
        `--nexapass-version=${encodeURIComponent(app.getVersion())}`,
        `--nexapass-os=${encodeURIComponent(osLabel())}`,
      ],
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  mainWindow.once("ready-to-show", () => mainWindow.show());
  mainWindow.loadURL(`${APP_ORIGIN}/index.html`);

  // Open external links in the system browser, never inside the app.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("https://") || url.startsWith("http://")) {
      shell.openExternal(url);
    }
    return { action: "deny" };
  });

  // Never navigate away from the app's own origin.
  mainWindow.webContents.on("will-navigate", (event, url) => {
    if (!url.startsWith(APP_ORIGIN)) {
      event.preventDefault();
    }
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

function showAbout() {
  const win = BrowserWindow.getFocusedWindow() || mainWindow;
  if (win) {
    win.show();
    win.webContents.send("show-about");
  }
}

function buildMenu() {
  const isMac = process.platform === "darwin";
  const aboutItem = { label: "About NexaPass", click: showAbout };
  const helpLinks = [
    { label: "NexaPass on GitHub", click: () => shell.openExternal(REPO_URL) },
    {
      label: "Report an Issue",
      click: () => shell.openExternal(`${REPO_URL}/issues/new`),
    },
  ];

  const template = [
    ...(isMac
      ? [
          {
            label: app.name,
            submenu: [
              aboutItem,
              { type: "separator" },
              { role: "services" },
              { type: "separator" },
              { role: "hide" },
              { role: "hideOthers" },
              { role: "unhide" },
              { type: "separator" },
              { role: "quit" },
            ],
          },
        ]
      : []),
    { role: "fileMenu" },
    { role: "editMenu" },
    { role: "viewMenu" },
    { role: "windowMenu" },
    {
      role: "help",
      submenu: isMac ? helpLinks : [...helpLinks, { type: "separator" }, aboutItem],
    },
  ];

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function registerIpc() {
  ipcMain.on("set-theme", (_event, mode) => {
    if (mode === "light" || mode === "dark" || mode === "system") {
      nativeTheme.themeSource = mode;
      for (const win of BrowserWindow.getAllWindows()) {
        win.setBackgroundColor(themeBackground());
      }
    }
  });
}

app.setAboutPanelOptions({
  applicationName: "NexaPass",
  copyright: "© 2026 NexaSecure Cloud and AI",
});

app.whenReady().then(() => {
  registerIpc();
  registerVaultStorage();
  buildMenu();
  registerAppProtocol();
  registerDownloadHandler();
  createWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});
