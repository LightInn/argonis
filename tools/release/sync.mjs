// Après « changeset version » : recopie les versions là où Go et Rust les lisent, et remet les
// journaux au format du dépôt (## [X.Y.Z] - date, titres en français).
import { readFileSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { packages, versionOf } from "./packages.mjs";

const day = new Date().toISOString().slice(0, 10);
const titles = { "Major Changes": "Ruptures", "Minor Changes": "Nouveautés", "Patch Changes": "Corrections" };

function fixChangelog(path, version) {
  if (!existsSync(path)) return;
  let log = readFileSync(path, "utf8");
  // changeset écrit « ## X.Y.Z » ; le dépôt garde « ## [X.Y.Z] - AAAA-MM-JJ »
  log = log.replace(new RegExp("^## " + version.replaceAll(".", "\\.") + "$", "m"), `## [${version}] - ${day}`);
  for (const [en, fr] of Object.entries(titles)) log = log.replaceAll(`### ${en}`, `### ${fr}`);
  writeFileSync(path, log.replace(/\n{3,}/g, "\n\n"));
}

// Cargo.toml : [workspace.package] version ; Cargo.lock : les crates du workspace
function syncCargo(version) {
  const manifest = "desktop/Cargo.toml";
  const toml = readFileSync(manifest, "utf8");
  const next = toml.replace(/(\[workspace\.package\][^[]*?\nversion = ")[^"]*(")/, `$1${version}$2`);
  if (next === toml && !toml.includes(`version = "${version}"`)) throw new Error("version introuvable dans " + manifest);
  writeFileSync(manifest, next);
  const crates = readdirSync("desktop/crates").map((d) => {
    const m = readFileSync(`desktop/crates/${d}/Cargo.toml`, "utf8").match(/^name = "([^"]+)"/m);
    return m && m[1];
  }).filter(Boolean);
  const lockPath = "desktop/Cargo.lock";
  let lock = readFileSync(lockPath, "utf8");
  for (const c of crates) lock = lock.replace(new RegExp(`(name = "${c}"\\nversion = ")[^"]*(")`), `$1${version}$2`);
  writeFileSync(lockPath, lock);
}

for (const pkg of packages) {
  const v = versionOf(pkg);
  fixChangelog(pkg.dir + "/CHANGELOG.md", v);
  if (pkg.name === "argonis-desktop") syncCargo(v);
  console.log(`sync : ${pkg.name} ${v}`);
}
