// Check for updates: one click looks up the newest GitHub release, downloads
// the installer for this computer into Downloads, checks it against the SHA-256
// GitHub publishes for it, and opens it. The user finishes the install.
// Nothing runs on its own: the network is only used after a click.
// Nothing here is specific to one app: the name, repository and installer names
// are passed in (see the main process file). Copied from NexaShot.
// No Electron imports, so tests can run it in Node.
const path = require("node:path");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const { createHash } = require("node:crypto");

const STALL_MS = 60000; // give up when nothing arrives for this long

function parseVersion(v) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(v || "").trim());
  return m ? m.slice(1).map(Number) : null;
}

function isNewer(candidate, current) {
  const a = parseVersion(candidate), b = parseVersion(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

async function sha256(file) {
  const hash = createHash("sha256");
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
  return hash.digest("hex");
}

class UpdateError extends Error {}

// What the button, the line beside it and the update window's title say.
function describe(s, app, platform) {
  const mb = (n) => Math.round((n || 0) / 1e6);
  switch (s.status) {
    case "checking": return { title: "Checking for updates…", text: "Checking for updates…", button: "Cancel", action: "cancel" };
    case "current": return { title: "You're up to date", text: `${app} ${s.current} is the newest version.`, button: "Check for Updates", action: "run" };
    case "downloading": return { title: "A new version is available", text: `Downloading ${app} ${s.version}: ${mb(s.received)} of ${mb(s.total)} MB`, button: "Cancel", action: "cancel" };
    case "ready": {
      const how = !s.opened ? `It's in your Downloads folder. Quit ${app}, then open it from there.`
        : platform === "darwin" ? `Quit ${app}, then drag the new one into Applications and choose Replace.`
        : `Quit ${app}, then follow the installer.`;
      return { title: `${app} ${s.version} is ready to install`, text: `${app} ${s.version} is downloaded. ${how}`, button: `Quit ${app}`, action: "quit" };
    }
    case "error": return { title: "The update didn't finish", text: s.error, button: "Try Again", action: "run" };
    default: return { title: "Check for Updates", text: "", button: "Check for Updates", action: "run" };
  }
}

/**
 * opts: { appName, version, repoUrl (https://github.com/owner/repo), platform,
 *         installerName(version) -> the release file for this computer,
 *         portable (Windows portable .exe), downloadsDir(), fetch,
 *         openPath(file) -> error string or "", reveal(file), onState(state) }
 * state: { status, current, title, text, button, action, ... } where status is
 * idle | checking | current | downloading | ready | error
 */
function createUpdater(opts) {
  const full = (s) => { const st = { current: opts.version, ...s }; return { ...st, ...describe(st, opts.appName, opts.platform) }; };
  let state = full({ status: "idle" });
  let controller = null;

  const set = (next) => { state = full(next); opts.onState?.(state); };

  // Runs one request, aborted by cancel() or when it stalls.
  async function request(url, headers, consume) {
    const { signal } = controller;
    const stall = new AbortController();
    let timer;
    const alive = () => { clearTimeout(timer); timer = setTimeout(() => stall.abort(), opts.stallMs || STALL_MS); };
    alive();
    try {
      const res = await opts.fetch(url, { headers, signal: AbortSignal.any([signal, stall.signal]) });
      return await consume(res, alive);
    } catch (err) {
      if (err instanceof UpdateError || signal.aborted) throw err;
      if (err && typeof err.code === "string" && /^(ENOSPC|EACCES|EPERM|EROFS|EDQUOT)$/.test(err.code)) {
        throw new UpdateError(err.code === "ENOSPC" || err.code === "EDQUOT" ? "There isn't enough free disk space for the download." : `${opts.appName} can't save to your Downloads folder.`);
      }
      throw new UpdateError("Couldn't reach GitHub. Check your internet connection and try again.");
    } finally { clearTimeout(timer); }
  }

  async function latestRelease() {
    const api = opts.repoUrl.replace("https://github.com/", "https://api.github.com/repos/") + "/releases/latest";
    return request(api, { Accept: "application/vnd.github+json" }, async (res) => {
      if (res.status === 403 || res.status === 429) throw new UpdateError("GitHub is limiting requests from your network. Try again in an hour.");
      if (!res.ok) throw new UpdateError(`GitHub couldn't be checked (error ${res.status}). Try again later.`);
      return res.json();
    });
  }

  async function download(asset, version) {
    const digest = /^sha256:([0-9a-f]{64})$/i.exec(asset.digest || "")?.[1].toLowerCase();
    if (!digest || !String(asset.browser_download_url).startsWith(`${opts.repoUrl}/releases/download/`)) {
      throw new UpdateError(`The ${version} installer couldn't be verified, so it wasn't downloaded.`);
    }
    const dir = opts.downloadsDir();
    const ext = path.extname(asset.name), base = path.basename(asset.name, ext);
    let file = path.join(dir, asset.name);
    // Already downloaded earlier? Use it. A different file with that name is left alone.
    for (let i = 2; fs.existsSync(file); i++) {
      if (await sha256(file).catch(() => "") === digest) return file;
      file = path.join(dir, `${base} (${i})${ext}`);
    }

    const part = `${file}.download`;
    const progress = (received) => set({ status: "downloading", version, received, total: asset.size });
    progress(0);
    try {
      await request(asset.browser_download_url, {}, async (res, alive) => {
        if (!res.ok || !res.body) throw new UpdateError(`The download failed (error ${res.status}). Try again later.`);
        const hash = createHash("sha256");
        const out = await fsp.open(part, "w");
        let received = 0, shown = Date.now();
        try {
          for await (const chunk of res.body) {
            alive();
            hash.update(chunk);
            await out.writeFile(chunk);
            received += chunk.length;
            if (Date.now() - shown > 200) { shown = Date.now(); progress(received); }
          }
        } finally { await out.close(); }
        if (hash.digest("hex") !== digest) throw new UpdateError("The download was damaged, so it was deleted. Try again.");
      });
      controller.signal.throwIfAborted();
      await fsp.rename(part, file);
    } catch (err) {
      await fsp.rm(part, { force: true }).catch(() => {});
      throw err;
    }
    return file;
  }

  async function run() {
    if (controller) return state; // already checking or downloading
    controller = new AbortController();
    const { signal } = controller;
    set({ status: "checking" });
    try {
      const release = await latestRelease();
      if (!parseVersion(release.tag_name)) throw new UpdateError("GitHub's answer couldn't be read. Try again later.");
      const version = parseVersion(release.tag_name).join(".");
      if (!isNewer(version, opts.version)) { set({ status: "current" }); return state; }
      const name = opts.installerName(version);
      const asset = (release.assets || []).find((a) => a.name === name && a.state !== "starter");
      if (!asset) throw new UpdateError(`${opts.appName} ${version} is out, but its installer for this computer isn't available yet. Try again later.`);
      const file = await download(asset, version);
      signal.throwIfAborted();
      // The portable .exe is the app itself, and it can't start while this copy
      // runs, so show it in its folder instead of opening it.
      const failed = opts.portable ? (opts.reveal(file), "") : await opts.openPath(file);
      if (failed) opts.reveal(file);
      set({ status: "ready", version, file, opened: !opts.portable && !failed });
    } catch (err) {
      if (signal.aborted) set({ status: "idle" });
      else {
        if (!(err instanceof UpdateError)) console.error(`${opts.appName}: update failed`, err);
        set({ status: "error", error: err instanceof UpdateError ? err.message : "The update didn't work. Try again later." });
      }
    } finally { controller = null; }
    return state;
  }

  return { run, cancel: () => controller?.abort(), state: () => state };
}

module.exports = { createUpdater, isNewer };
