// Publie ce que la PR « Versions » a fusionné : pour chaque paquet dont la version n'a pas
// encore de tag, crée le tag annoté sur HEAD, le pousse, puis lance le workflow qui construit
// et publie (un tag poussé avec le jeton de la CI ne déclenche pas les workflows ; un
// workflow_dispatch, si). Sans rien de nouveau, ne fait rien.
//   node tools/release/tag.mjs [--dry-run]
import { execFileSync } from "node:child_process";
import { packages, versionOf } from "./packages.mjs";

const dry = process.argv.includes("--dry-run");
const git = (...a) => execFileSync("git", a, { encoding: "utf8" }).trim();
const exists = (tag) => {
  try { git("rev-parse", "-q", "--verify", `refs/tags/${tag}`); return true; } catch { return false; }
};

git("fetch", "-q", "--tags", "origin");
const todo = packages.map((p) => ({ ...p, version: versionOf(p) })).map((p) => ({ ...p, tagName: p.tag(p.version) }))
  .filter((p) => !exists(p.tagName));
if (todo.length === 0) { console.log("tag : rien de nouveau à publier"); process.exit(0); }
for (const p of todo) {
  console.log(`tag : ${p.tagName} (${p.name} ${p.version}) → ${p.workflow}`);
  if (dry) continue;
  git("tag", "-a", p.tagName, "-m", `${p.name} ${p.version}`);
  git("push", "origin", `refs/tags/${p.tagName}`);
  execFileSync("gh", ["workflow", "run", p.workflow, "--ref", p.tagName], { stdio: "inherit" });
}
