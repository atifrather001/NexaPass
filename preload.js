/**
 * NexaPass - preload bridge (runs sandboxed, with context isolation).
 *
 * Exposes a tiny, read-only API to the web app:
 *  - app/runtime version info for the About dialog
 *  - a listener for the native "About NexaPass" menu item
 *  - a way to tell the native window which theme the user picked
 *  - vault file storage in a user-chosen (e.g. cloud-synced) folder
 */
const { contextBridge, ipcRenderer } = require("electron");

function argValue(name) {
  const prefix = `--${name}=`;
  const arg = process.argv.find((a) => a.startsWith(prefix));
  return arg ? decodeURIComponent(arg.slice(prefix.length)) : "";
}

contextBridge.exposeInMainWorld("nexapass", {
  isDesktop: true,
  info: Object.freeze({
    appVersion: argValue("nexapass-version"),
    os: argValue("nexapass-os"),
    electron: process.versions.electron,
    chrome: process.versions.chrome,
    node: process.versions.node,
  }),
  onShowAbout(callback) {
    ipcRenderer.on("show-about", () => callback());
  },
  vault: Object.freeze({
    getLocation: () => ipcRenderer.invoke("vault:get-location"),
    detectFolders: () => ipcRenderer.invoke("vault:detect-folders"),
    chooseFolder: () => ipcRenderer.invoke("vault:choose-folder"),
    read: (folder) => ipcRenderer.invoke("vault:read", folder ? { folder } : null),
    write: (args) => ipcRenderer.invoke("vault:write", args),
    stat: () => ipcRenderer.invoke("vault:stat"),
    backup: (folder) => ipcRenderer.invoke("vault:backup", folder),
    setLocation: (loc) => ipcRenderer.invoke("vault:set-location", loc),
    reveal: () => ipcRenderer.invoke("vault:reveal"),
  }),
  setTheme(mode) {
    if (mode === "light" || mode === "dark" || mode === "system") {
      ipcRenderer.send("set-theme", mode);
    }
  },
});
