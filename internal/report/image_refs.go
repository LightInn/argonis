package report

import "slices"

// ImageRefs : par image (identifiant), les références distinctes sous lesquelles ses conteneurs
// tournent, et ses tags locaux (RepoTags), triées. La version du binaire Go qu'une image livre se
// lit sur toutes (issue 39) : ce qui en est tiré ne dépend pas de l'ordre des conteneurs.
func ImageRefs(cs []Container) map[string][]string {
	refs := map[string][]string{}
	for _, c := range cs {
		if c.ImageID == "" {
			continue
		}
		for _, ref := range append([]string{c.Image}, c.RepoTags...) {
			if ref != "" && !slices.Contains(refs[c.ImageID], ref) {
				refs[c.ImageID] = append(refs[c.ImageID], ref)
			}
		}
	}
	for _, r := range refs {
		slices.Sort(r)
	}
	return refs
}
