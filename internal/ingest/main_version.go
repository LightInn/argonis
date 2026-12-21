package ingest

import (
	"context"

	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// resolveDevel rend sa version au module Go resté « (devel) » d'une image déjà inventoriée,
// quand une référence sous laquelle elle tourne maintenant la rend lisible (issue 39) : un
// conteneur sous un tag de version, ou sous le nom du logiciel qui rend son étiquette OCI de
// version lisible. L'image n'est pas réanalysée. À chaque tour, une seule lecture de la petite
// table des sources ; rien de plus tant qu'aucune image de la machine n'a de module sans version.
func resolveDevel(ctx context.Context, st *store.Store, node string, r *report.Report) error {
	if len(r.Containers) == 0 {
		return nil
	}
	imgs, err := st.DevelImages(ctx, ImageSource(node, ""))
	if err != nil || len(imgs) == 0 {
		return err
	}
	refs := map[string][]string{}
	for id, rs := range report.ImageRefs(r.Containers) {
		refs[ImageSource(node, clip(id))] = rs
	}
	for _, im := range imgs {
		if err := resolveImage(ctx, st, im, refs[im.Source]); err != nil {
			return err
		}
	}
	return nil
}

// resolveImage rend leur version aux modules de l'image qui la lisent sur ses références refs
// (aucune : l'image ne tourne plus ici, rien de neuf).
func resolveImage(ctx context.Context, st *store.Store, im store.DevelImage, refs []string) error {
	for _, m := range im.Modules {
		if v := inventory.MainVersion(m, refs, im.Origin, im.Version); v != "" && len(refs) > 0 {
			if err := st.ResolveDevel(ctx, im.Source, m, v); err != nil {
				return err
			}
		}
	}
	return nil
}
