import { spawnSync } from "node:child_process";
import { access, readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const required = [
  "packages/oe/package.json",
  "packages/oe-darwin-arm64/package.json",
  "packages/oe-darwin-x64/package.json",
  "packages/oe-linux-arm64/package.json",
  "packages/oe-linux-x64/package.json",
  "packages/oe-win32-arm64/package.json",
  "packages/oe-win32-x64/package.json",
  "Formula/oe.rb.in",
  "scripts/render-homebrew.mjs",
  ".github/workflows/release.yml",
  "scripts/test-native-install.mjs",
  "scripts/verify-release-sbom.mjs",
];

for (const relative of required) {
  await access(path.join(root, relative));
}

// Each target gets a distinct digest, so a swapped platform mapping fails. A
// manifest without one platform archive must stop the render.
const homebrewTargets = [
  "darwin_arm64",
  "darwin_amd64",
  "linux_arm64",
  "linux_amd64",
];
const homebrewVersion = "9.8.7";
const homebrewManifest = homebrewTargets.map((target, index) => {
  const digest = String(index + 1).repeat(64);
  return `${digest}  oe_${homebrewVersion}_${target}.tar.gz\n`;
});
const renderer = path.join(root, "scripts/render-homebrew.mjs");
const rendered = spawnSync(process.execPath, [renderer, homebrewVersion], {
  input: homebrewManifest.join(""),
  encoding: "utf8",
});
if (rendered.status !== 0)
  throw new Error(rendered.stderr || "Homebrew render failed");
for (const [index, target] of homebrewTargets.entries()) {
  const name = `oe_${homebrewVersion}_${target}.tar.gz`;
  const digest = String(index + 1).repeat(64);
  const url = `https://github.com/open-e2ee/oe/releases/download/v${homebrewVersion}/${name}`;
  if (!rendered.stdout.includes(`url "${url}"\n      sha256 "${digest}"`)) {
    throw new Error(
      `Homebrew formula does not pin ${name} to its release checksum`,
    );
  }
}
const missing = spawnSync(process.execPath, [renderer, homebrewVersion], {
  input: homebrewManifest.slice(1).join(""),
  encoding: "utf8",
});
if (
  missing.status !== 1 ||
  !missing.stderr.includes("missing release checksum")
) {
  throw new Error("Homebrew renderer accepted an incomplete manifest");
}

const cli = JSON.parse(
  await readFile(path.join(root, "packages/oe/package.json"), "utf8"),
);
const workspace = JSON.parse(
  await readFile(path.join(root, "package.json"), "utf8"),
);
const packageNames = [
  "oe",
  "oe-darwin-arm64",
  "oe-darwin-x64",
  "oe-linux-arm64",
  "oe-linux-x64",
  "oe-win32-arm64",
  "oe-win32-x64",
];
for (const packageName of packageNames) {
  const manifest = JSON.parse(
    await readFile(
      path.join(root, "packages", packageName, "package.json"),
      "utf8",
    ),
  );
  if (manifest.version !== workspace.version) {
    throw new Error(
      `${manifest.name} version ${manifest.version} does not match workspace ${workspace.version}`,
    );
  }
}
if (cli.scripts?.postinstall) {
  throw new Error("@open-e2ee/oe must not use a postinstall download");
}
if (Object.keys(cli.optionalDependencies ?? {}).length !== 6) {
  throw new Error(
    "@open-e2ee/oe must declare all six optional platform packages",
  );
}

const launcher = await readFile(
  path.join(root, "packages/oe/bin/oe.js"),
  "utf8",
);
if (/\bfetch\s*\(|https?:\/\//.test(launcher)) {
  throw new Error("the npm launcher must not contain a binary download path");
}

for (const packageName of Object.keys(cli.optionalDependencies)) {
  const sourceDirectory = path.join(
    root,
    "packages",
    packageName.replace("@open-e2ee/", ""),
    "bin",
  );
  const files = await readdir(sourceDirectory);
  if (files.some((file) => file === "oe" || file === "oe.exe")) {
    throw new Error(
      `source package ${packageName} contains a generated binary`,
    );
  }
}

const releaseWorkflow = await readFile(
  path.join(root, ".github/workflows/release.yml"),
  "utf8",
);
for (const contract of [
  "id-token: write",
  "attestations: write",
  "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
  "go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.10.0",
  "cyclonedx-gomod mod -licenses -std -short-purls -json -noserial -notimestamp",
  "-output dist/artifacts/cli-sbom.cdx.json",
  "node scripts/verify-release-sbom.mjs",
  "sha256sum cli-sbom.cdx.json >> checksums.txt",
  "subject-path: dist/artifacts/*",
  "--provenance",
  'tags: ["v*"]',
  "gh release upload",
  'gh release edit "$VERSION" --draft=false',
  'OE_RELEASE_VERSION="${VERSION#v}" go test',
  "needs: release",
  "gh attestation verify",
  '--source-ref "refs/tags/$TAG"',
  '--source-digest "$source_commit"',
  "node scripts/render-homebrew.mjs",
  "actions/create-github-app-token@",
  "app-id: ${{ vars.HOMEBREW_TAP_APP_ID }}",
  "private-key: ${{ secrets.HOMEBREW_TAP_APP_PRIVATE_KEY }}",
  "owner: open-e2ee\n          repositories: homebrew-tap\n          permission-contents: write",
  "The repository variable HOMEBREW_TAP_APP_ID is missing",
  "The repository secret HOMEBREW_TAP_APP_PRIVATE_KEY is missing",
  "token: ${{ steps.tap-token.outputs.token }}",
  "git push origin HEAD:refs/heads/main",
  "npm view",
  "\n          cache: false\n",
  "\n          package-manager-cache: false\n",
]) {
  if (!releaseWorkflow.includes(contract)) {
    throw new Error(`release workflow is missing ${contract}`);
  }
}

for (const forbidden of [
  "workflow_dispatch:",
  "NPM_BOOTSTRAP_TOKEN",
  "HOMEBREW_TAP_DEPLOY_KEY",
  "cache: true",
  "cache: npm",
  "actions/cache",
]) {
  if (releaseWorkflow.includes(forbidden)) {
    throw new Error(`release workflow must not contain ${forbidden}`);
  }
}

const packageLock = await readFile(
  path.join(root, "package-lock.json"),
  "utf8",
);
if (/\b(segment|posthog|mixpanel|amplitude|sentry)\b/i.test(packageLock)) {
  throw new Error("CLI dependencies contain a telemetry package");
}

process.stdout.write("packaging contract passed\n");
