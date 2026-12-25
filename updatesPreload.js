const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("updatesWindow", {
  get: () => ipcRenderer.invoke("updates:get"),
  act: (action) => ipcRenderer.send("updates:act", action),
  onState: (cb) => { ipcRenderer.on("updates:state", (_e, state) => cb(state)); },
  close: () => ipcRenderer.send("updates:close"),
});
