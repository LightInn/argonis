package intrusiontest

import (
	"context"
	"time"

	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/store"
)

// Pass fait un passage complet sur la machine, comme le collecteur : contrôles de l'étape 1,
// classés tant que la référence attend d'être validée (ensuite, seuls les fichiers changés),
// enregistrés à l'instant at.
func Pass(ctx context.Context, st *store.Store, node string, r intrusion.Reader, at time.Time) error {
	stamps, err := st.IntrusionFileCache(ctx, node)
	if err != nil {
		return err
	}
	cache := intrusion.FileCache{}
	for p, s := range stamps {
		cache[p] = intrusion.FileStamp{Fingerprint: s.Fingerprint, Size: s.Size, ModTime: s.ModTime}
	}
	env := intrusion.NewEnv(r, cache, nil)
	classify, err := st.IntrusionClassify(ctx, node)
	if err != nil {
		return err
	}
	env.Classify(classify)
	env.ClassifyChanged(true)
	res := intrusion.Run(ctx, intrusion.Stage1(), env, 0)
	obs := make([]store.IntrusionObs, len(res.Observations))
	for i, o := range res.Observations {
		obs[i] = store.IntrusionObs{
			Check: o.Check, Key: o.Key, Kind: string(o.Kind), Severity: string(o.Severity), Title: o.Title,
			Detail: o.Detail, Fingerprint: o.Fingerprint, Path: o.Path, Size: o.Size, ModTime: o.ModTime,
			Expected: o.Expected, Reason: o.Reason, Package: o.Package, Inert: o.Inert,
		}
	}
	ran := map[string]bool{}
	for _, id := range res.Ran {
		ran[id] = res.Removal[id]
	}
	if _, err := st.RecordIntrusion(ctx, node, ran, obs, at); err != nil {
		return err
	}
	files, bytes := env.Counters()
	return st.SaveIntrusionRun(ctx, store.IntrusionRun{
		Node: node, StartedAt: at, FinishedAt: at.Add(3 * time.Second), OK: len(res.Ran) > 0, Incomplete: res.Incomplete,
		Unreadable: res.Unreadable, Unavailable: res.Unavailable, Skipped: res.Skipped, Files: files, Bytes: bytes, CPUms: 40,
	})
}

// Validate valide la référence en attente de node telle qu'elle est.
func Validate(ctx context.Context, st *store.Store, node string, at time.Time) error {
	pend, err := st.PendingBaseline(ctx, node)
	if err != nil {
		return err
	}
	return st.ValidateIntrusionBaseline(ctx, node, store.PendingDigest(pend), at)
}
