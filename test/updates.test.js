// Checks updates.js against a made-up GitHub: which installer each
// computer gets, and that a bad, missing or cancelled download never opens.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { createUpdater, isNewer } = require("../updates");
const { installerName } = require("../installers");

const REPO = "https://github.com/atifrather001/NexaPass";
const names = ["mac-arm64.dmg", "mac-x64.dmg", "win-x64-setup.exe", "win-x64-portable.exe"].map((n) => `NexaPass-1.12.0-${n}`);
const body = (name) => Buffer.from(`installer ${name}`.repeat(1000));
const release = () => ({
  tag_name: "v1.12.0",
  assets: names.map((name) => ({
    name, state: "uploaded", size: body(name).length,
    digest: "sha256:" + createHash("sha256").update(body(name)).digest("hex"),
    browser_download_url: `${REPO}/releases/download/v1.12.0/${name}`,
  })),
});

async function run(over = {}, rel = release(), prepare) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nexapass-updates-"));
  const opened = [], revealed = [], states = [];
  let downloads = 0;
  const target = { platform: "darwin", arch: "arm64", portable: false, ...over };
  const u = createUpdater({
    appName: "NexaPass", version: "1.11.0", repoUrl: REPO, ...target,
    installerName: (v) => installerName(v, target),
    downloadsDir: () => dir,
    fetch: async (url) => {
      if (url === "https://api.github.com/repos/atifrather001/NexaPass/releases/latest") return new Response(JSON.stringify(rel));
      downloads++;
      return new Response(body(path.basename(url)));
    },
    openPath: async (f) => { opened.push(path.basename(f)); return ""; },
    reveal: (f) => revealed.push(path.basename(f)),
    onState: (s) => { states.push(s.status); over.watch?.(s, u); },
    ...over,
  });
  prepare?.(dir);
  const state = await u.run();
  const files = fs.readdirSync(dir).sort();
  fs.rmSync(dir, { recursive: true, force: true });
  return { state, opened, revealed, files, downloads, states };
}

test("release file names match electron-builder's", () => {
  const { build } = require("../package.json");
  const made = (pattern, arch, ext) => pattern
    .replace("${productName}", build.productName).replace("${version}", "1.12.0").replace("${arch}", arch).replace("${ext}", ext);
  assert.deepEqual(names, [
    made(build.mac.artifactName, "arm64", "dmg"), made(build.mac.artifactName, "x64", "dmg"),
    made(build.nsis.artifactName, "x64", "exe"), made(build.portable.artifactName, "x64", "exe"),
  ]);
  for (const file of ["updates.js", "updates.html", "updatesPreload.js", "installers.js"]) assert(build.files.includes(file));
});

test("check for updates", async () => {
  assert(isNewer("1.10.0", "1.9.9") && isNewer("v2.0.0", "1.99.0"));
  assert(!isNewer("1.11.0", "1.11.0") && !isNewer("1.9.0", "1.11.0") && !isNewer("junk", "1.0.0"));

  for (const [over, name] of [
    [{}, names[0]], [{ arch: "x64" }, names[1]],
    [{ platform: "win32", arch: "x64" }, names[2]],
  ]) {
    const r = await run(over);
    assert.equal(r.state.status, "ready");
    assert.deepEqual([r.opened, r.files], [[name], [name]]);
  }

  let r = await run({ platform: "win32", arch: "x64", portable: true });
  assert.deepEqual([r.opened, r.revealed, r.state.opened], [[], [names[3]], false]);

  r = await run({ version: "1.12.0" });
  assert.deepEqual([r.state.status, r.files], ["current", []]);

  // Damaged, unverifiable, from elsewhere, or not uploaded yet: nothing kept or opened.
  const change = (f) => { const x = release(); f(x.assets[0], x); return x; };
  for (const rel of [
    change((a) => { a.digest = "sha256:" + "0".repeat(64); }),
    change((a) => { a.digest = null; }),
    change((a) => { a.browser_download_url = "https://example.com/" + a.name; }),
    change((_, x) => { x.assets = []; }),
  ]) {
    r = await run({}, rel);
    assert.deepEqual([r.state.status, r.opened, r.files], ["error", [], []]);
  }

  // Already downloaded: opened again without a second download.
  r = await run({}, release(), (d) => fs.writeFileSync(path.join(d, names[0]), body(names[0])));
  assert.deepEqual([r.downloads, r.opened], [0, [names[0]]]);
  // Another file with that name is left alone.
  r = await run({}, release(), (d) => fs.writeFileSync(path.join(d, names[0]), "mine"));
  assert.deepEqual([r.opened, r.files.length], [["NexaPass-1.12.0-mac-arm64 (2).dmg"], 2]);

  r = await run({ watch: (s, u) => { if (s.status === "downloading") u.cancel(); } });
  assert.deepEqual([r.state.status, r.opened, r.files], ["idle", [], []]);

  r = await run({ fetch: async () => { throw new TypeError("offline"); } });
  assert.match(r.state.text, /internet connection/);
  r = await run({ stallMs: 50, fetch: (_u, { signal }) => new Promise((_, no) => signal.addEventListener("abort", () => no(signal.reason))) });
  assert.equal(r.state.status, "error");
  r = await run({ fetch: async () => new Response("{}", { status: 403 }) });
  assert.match(r.state.text, /limiting/);
});
