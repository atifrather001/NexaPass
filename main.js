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
 *  - The only network use is Check for Updates (GitHub), and only after a click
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
const { createUpdater } = require("./updates");
const { installerName } = require("./installers");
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
  const win = mainWindow;
  if (win) {
    win.show();
    win.webContents.send("show-about");
  }
}

// --- Check for Updates: the work is in updates.js. The update window (from the
// menu) and the About dialog both show its state. ---
let updateWindow = null;
const isPortable = Boolean(process.env.PORTABLE_EXECUTABLE_FILE); // set by the portable .exe
const updater = createUpdater({
  appName: "NexaPass",
  version: app.getVersion(),
  repoUrl: REPO_URL,
  platform: process.platform,
  portable: isPortable,
  installerName: (version) =>
    installerName(version, {
      platform: process.platform,
      // An Intel copy running on an Apple silicon Mac gets the Apple silicon build.
      arch: app.runningUnderARM64Translation ? "arm64" : process.arch,
      portable: isPortable,
    }),
  downloadsDir: () => app.getPath("downloads"),
  fetch: (url, init) => net.fetch(url, init),
  openPath: (file) => shell.openPath(file),
  reveal: (file) => shell.showItemInFolder(file),
  onState: (state) => {
    for (const win of [mainWindow, updateWindow]) {
      if (win && !win.isDestroyed()) win.webContents.send("updates:state", state);
    }
  },
});

// From the menu: check right away and show the result in its own small window.
function checkForUpdates() {
  void updater.run();
  if (updateWindow) {
    updateWindow.show();
    updateWindow.focus();
    return;
  }
  updateWindow = new BrowserWindow({
    width: 440,
    height: 210,
    useContentSize: true,
    resizable: false,
    minimizable: false,
    maximizable: false,
    fullscreenable: false,
    show: false,
    title: "Check for Updates",
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#171B21" : "#F4F6F8",
    titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "updatesPreload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  updateWindow.setMenu(null);
  updateWindow.loadFile(path.join(__dirname, "updates.html"));
  updateWindow.once("ready-to-show", () => updateWindow?.show());
  updateWindow.on("closed", () => {
    updateWindow = null;
  });
}

function buildMenu() {
  const isMac = process.platform === "darwin";
  const aboutItem = { label: "About NexaPass", click: showAbout };
  const updateItem = { label: "Check for Updates…", click: checkForUpdates };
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
              updateItem,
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
      submenu: isMac ? helpLinks : [...helpLinks, { type: "separator" }, updateItem, aboutItem],
    },
  ];

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function registerIpc() {
  ipcMain.handle("updates:get", () => updater.state());
  ipcMain.on("updates:act", (_event, action) => {
    if (action === "run") void updater.run();
    else if (action === "cancel") updater.cancel();
    else if (action === "quit") app.quit();
  });
  ipcMain.on("updates:close", () => updateWindow?.close());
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
    if (!mainWindow) {
      createWindow();
    }
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});
