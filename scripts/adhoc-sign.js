/**
 * electron-builder afterPack hook.
 *
 * NexaPass has no Apple Developer ID certificate yet, so electron-builder
 * skips code signing. On Apple silicon an app whose signature does not match
 * its contents will not launch, so we ad-hoc sign the packed .app here
 * (before the .dmg / .zip are created). Gatekeeper still treats it as an
 * unidentified developer; see README for how to open it the first time.
 */
const { execFileSync } = require("node:child_process");
const path = require("node:path");

exports.default = async function adhocSign(context) {
  if (context.electronPlatformName !== "darwin") return;
  const appName = `${context.packager.appInfo.productFilename}.app`;
  const appPath = path.join(context.appOutDir, appName);
  execFileSync("codesign", ["--force", "--deep", "--sign", "-", appPath], {
    stdio: "inherit",
  });
  execFileSync("codesign", ["--verify", "--deep", "--strict", appPath], {
    stdio: "inherit",
  });
  console.log(`  • ad-hoc signed  ${appPath}`);
};
