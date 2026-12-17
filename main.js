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
 *  - Only three known local files are served by the custom protocol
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
} = require("electron");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const APP_SCHEME = "nexapass";
const APP_ORIGIN = `${APP_SCHEME}://app`;

const MIME_TYPES = {
  "index.html": "text/html; charset=utf-8",
  "style.css": "text/css; charset=utf-8",
  "app.js": "text/javascript; charset=utf-8",
};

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
    width: 1180,
    height: 760,
    minWidth: 900,
    minHeight: 560,
    title: "NexaPass",
    backgroundColor: "#f5f7fa",
    show: false,
    webPreferences: {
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

app.whenReady().then(() => {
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
