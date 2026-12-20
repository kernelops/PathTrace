// Writes ../src/pathtrace/web/static/build-info.json after `vite build`.
// sources_sha256 is the SHA-256 of one line per source file, sorted:
//   <posix path relative to ui/> NUL <sha256 of the file bytes, hex> LF
// over ui/src, ui/public, ui/index.html, ui/package-lock.json, ui/vite.config.ts and ui/tsconfig*.json.
// tests/web/test_static_assets.py recomputes it the same way, so a source change without a rebuild fails there.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(ui, "..", "src", "pathtrace", "web", "static");

function walk(dir) {
  const found = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) found.push(...walk(full));
    else found.push(full);
  }
  return found;
}

const files = [
  ...walk(join(ui, "src")),
  ...walk(join(ui, "public")),
  join(ui, "index.html"),
  join(ui, "package-lock.json"),
  join(ui, "vite.config.ts"),
  ...readdirSync(ui)
    .filter((name) => name.startsWith("tsconfig") && name.endsWith(".json"))
    .map((name) => join(ui, name)),
];

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const lines = files
  .map((file) => `${relative(ui, file).split(sep).join("/")}\0${sha256(readFileSync(file))}\n`)
  .sort();

const info = { sources_sha256: sha256(lines.join("")), files: lines.length };
writeFileSync(join(out, "build-info.json"), JSON.stringify(info, null, 2) + "\n");
console.log(`build-info.json: ${info.files} source files, ${info.sources_sha256.slice(0, 12)}`);
