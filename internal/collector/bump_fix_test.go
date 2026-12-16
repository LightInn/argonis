package collector

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Final #1 : un groupe illisible (GitHub coupé, jeton refusé) ne fait pas disparaître les données.
func TestSyncPRsKeepsDataWhenGroupExpansionFails(t *testing.T) {
	f := &fakeGH{orgs: `[{"full_name":"org/infra","archived":false}]`}
	gh := f.start(t)
	repos, _ := ParseBumpRepos("github:org/*")
	b, st := prBumper(t, gh, repos...)
	ctx := context.Background()
	_ = st.ReplaceBumps(ctx, "infra", []store.Bump{{ID: "i1", Scope: "infra", Kind: "image", Name: "x", Current: "1", Latest: "2"}})
	_ = st.ReplaceRepoPRs(ctx, "infra", []store.RepoPR{{Scope: "infra", Number: 1, UpdatedAt: time.Now()}})
	f.mu.Lock()
	f.status = http.StatusUnauthorized
	f.mu.Unlock()
	if err := b.SyncPRs(ctx); err == nil {
		t.Fatal("l'erreur doit être remontée")
	}
	if bs, _ := st.Bumps(ctx, false); len(bs) != 1 {
		t.Errorf("mises à jour purgées : %+v", bs)
	}
	if prs, _ := st.RepoPRs(ctx); len(prs) != 1 {
		t.Errorf("PR purgées : %+v", prs)
	}
}
