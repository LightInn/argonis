// Préversion d'Argonis Desktop : desktop-vX.Y.Z-beta.N, où X.Y.Z est la version que les
// changesets en attente donneront, et N le prochain numéro libre. Tag sur HEAD (main à jour),
// aucun commit : la CI publie une préversion, que personne ne reçoit sans la choisir.
//   node tools/release/beta.mjs [--dry-run]
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";

const dry = process.argv.includes("--dry-run");
const git = (...a) => execFileSync("git", a, { encoding: "utf8" }).trim();
const die = (m) => { console.error("beta : " + m); process.exit(1); };

if (git("rev-parse", "--abbrev-ref", "HEAD") !== "main") die("à lancer depuis main");
git("fetch", "-q", "--tags", "origin", "main");
if (git("rev-parse", "HEAD") !== git("rev-parse", "origin/main")) die("main n'est pas égale à origin/main");

const out = "node_modules/.beta-status.json";
execFileSync("npx", ["changeset", "status", "--output", out], { stdio: "ignore" });
const status = JSON.parse(readFileSync(out, "utf8"));
rmSync(out);
const rel = status.releases.find((r) => r.name === "argonis-desktop");
if (!rel) die("aucun changeset en attente pour argonis-desktop");
const v = rel.newVersion;
const taken = git("tag", "-l", `desktop-v${v}-beta.*`).split("\n").filter(Boolean)
  .map((t) => Number(t.split("-beta.")[1])).filter(Number.isInteger);
const tag = `desktop-v${v}-beta.${Math.max(0, ...taken) + 1}`;
console.log(`beta : ${tag}`);
if (dry) process.exit(0);
git("tag", "-a", tag, "-m", `argonis-desktop ${tag.slice(9)}`);
git("push", "origin", `refs/tags/${tag}`);
console.log("beta : tag poussé, desktop.yml publie la préversion");
