// Une ligne de journal par changeset : son texte tel quel, sans empreinte de commit.
// Les titres (« ## X.Y.Z », « ### Minor Changes ») sont recalés ensuite par tools/release/sync.mjs.
module.exports = {
  getReleaseLine: async (changeset) => {
    const [first, ...rest] = changeset.summary.trim().split("\n").map((l) => l.trimEnd());
    return ["- " + first, ...rest.map((l) => (l ? "  " + l : l))].join("\n");
  },
  getDependencyReleaseLine: async () => "",
};
