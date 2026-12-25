// The installer file names in a NexaPass release, as set by "artifactName" in
// package.json. Change both together, or Check for Updates won't find the file
// (test/updates.test.js checks this).
function installerName(version, { platform, arch, portable }) {
  if (platform === "darwin") return `NexaPass-${version}-mac-${arch === "arm64" ? "arm64" : "x64"}.dmg`;
  if (platform === "win32") return `NexaPass-${version}-win-x64-${portable ? "portable" : "setup"}.exe`;
  return null;
}

module.exports = { installerName };
