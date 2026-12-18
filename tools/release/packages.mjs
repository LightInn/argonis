// Les paquets versionnés par Changesets : où lire la version, quel tag elle donne, quel
// workflow publie ce tag. Le préfixe des tags ne change pas : les copies installées d'Argonis
// Desktop cherchent les releases desktop-vX.Y.Z, la mise à jour du serveur les vX.Y.Z.
import { readFileSync } from "node:fs";

export const packages = [
  { name: "argonis", dir: "cmd/argonis", tag: (v) => "v" + v, workflow: "release.yml" },
  { name: "argonis-desktop", dir: "desktop", tag: (v) => "desktop-v" + v, workflow: "desktop.yml" },
];

export function versionOf(pkg) {
  return JSON.parse(readFileSync(pkg.dir + "/package.json", "utf8")).version;
}
