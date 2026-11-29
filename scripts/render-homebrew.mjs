// Renders the Homebrew formula of one stable oe release from its checksum
// manifest. The release workflow pushes the result to open-e2ee/homebrew-tap.
import { readFileSync } from "node:fs";

const version = process.argv[2] ?? "";
if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(version)) {
  throw new Error(
    "usage: node scripts/render-homebrew.mjs <version> < checksums.txt",
  );
}

const checksums = new Map();
for (const line of readFileSync(0, "utf8").trimEnd().split(/\r?\n/)) {
  const entry = /^([a-f0-9]{64})  ([A-Za-z0-9_.-]+)$/.exec(line);
  if (!entry) throw new Error("invalid release checksum line");
  const [, digest, name] = entry;
  if (checksums.has(name))
    throw new Error(`duplicate release checksum for ${name}`);
  checksums.set(name, digest);
}

const values = { VERSION: version };
for (const target of [
  "darwin_arm64",
  "darwin_amd64",
  "linux_arm64",
  "linux_amd64",
]) {
  const name = `oe_${version}_${target}.tar.gz`;
  const digest = checksums.get(name);
  if (!digest) throw new Error(`missing release checksum for ${name}`);
  values[target.toUpperCase()] = digest;
}

const template = readFileSync(
  new URL("../Formula/oe.rb.in", import.meta.url),
  "utf8",
);
const formula = template.replace(/@([A-Z0-9_]+)@/g, (_, field) => {
  if (!Object.hasOwn(values, field))
    throw new Error(`unknown formula field ${field}`);
  return values[field];
});
process.stdout.write(formula);
