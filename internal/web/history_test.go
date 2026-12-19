package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

func TestHistoryPage(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if code, body, _ := get(t, h, "GET", "/historique", nil); code != 200 || !strings.Contains(body, "Le suivi commence") || !strings.Contains(body, `href="/historique" aria-current="page"`) {
		t.Fatalf("avant le suivi %d :\n%s", code, body)
	}

	ctx := context.Background()
	if err := st.RecordHistory(ctx); err != nil {
		t.Fatal(err)
	}
	// lodash est monté : la faille disparaît.
	if err := st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordHistory(ctx); err != nil {
		t.Fatal(err)
	}
	code, body, _ := get(t, h, "GET", "/historique", nil)
	for _, want := range []string{"GHSA-aaaa-bbbb-cccc", "4.17.15", `→ <span class="fix">4.17.21</span>`, "corrigée", "Aujourd&#39;hui", "traitées aujourd'hui", `class="meta-frieze"`, "&#34;kind&#34;:&#34;frieze&#34;", "Mon &lt;blog&gt;"} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("%q absent (%d)", want, code)
		}
	}
	if _, body, _ = get(t, h, "GET", "/historique?kind=new&period=all", nil); strings.Contains(body, "GHSA-aaaa-bbbb-cccc") {
		t.Error("filtre « nouvelles » : la correction ne doit pas y être")
	}
	today := time.Now().Format(time.DateOnly)
	if _, body, _ = get(t, h, "GET", "/historique?day="+today, nil); !strings.Contains(body, "GHSA-aaaa-bbbb-cccc") || !strings.Contains(body, `class="chip"`) {
		t.Error("le jour choisi sur la frise doit montrer sa correction")
	}
	if _, body, _ = get(t, h, "GET", "/historique?day=2001-01-01", nil); strings.Contains(body, "GHSA-aaaa-bbbb-cccc") {
		t.Error("un autre jour ne doit pas la montrer")
	}
}

func TestHistoryWith(t *testing.T) {
	d := historyData{Kind: "new", Period: "30", Noise: true}
	for _, c := range []struct{ key, val, want string }{
		{"kind", "", "/historique?noise=1&period=30#journal"},
		{"period", "7", "/historique?kind=new&noise=1#journal"},
		{"day", "2026-12-14", "/historique?day=2026-12-14&kind=new&noise=1#journal"},
		{"noise", "", "/historique?kind=new&period=30#journal"},
	} {
		if got := d.With(c.key, c.val); got != c.want {
			t.Errorf("With(%s, %q) = %s, attendu %s", c.key, c.val, got, c.want)
		}
	}
	d.Day, d.Period = time.Date(2026, 12, 14, 0, 0, 0, 0, time.Local), ""
	if got := d.With("period", "1"); got != "/historique?kind=new&noise=1&period=1#journal" {
		t.Errorf("choisir une période doit quitter le jour : %s", got)
	}
	if got := d.With("kind", "triage"); got != "/historique?day=2026-12-14&kind=triage&noise=1#journal" {
		t.Errorf("changer de genre garde le jour : %s", got)
	}
}

func TestFriezeScene(t *testing.T) {
	day := time.Date(2026, 12, 14, 0, 0, 0, 0, time.Local)
	hist := []store.HistoryDay{{Day: day.AddDate(0, 0, -1), Open: -1}, {Day: day, New: 2, NewSeverity: "CRITICAL", Resolved: 3, Open: 40}}
	var sc struct {
		Kind  string      `json:"kind"`
		First string      `json:"first"`
		Days  []friezeDay `json:"days"`
	}
	if err := json.Unmarshal([]byte(friezeScene(historyData{Period: "7", Day: day}, hist)), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Kind != "frieze" || sc.First != "13 déc." || len(sc.Days) != 2 {
		t.Fatalf("scène : %+v", sc)
	}
	if d := sc.Days[1]; d.Res != 3 || d.New != 2 || d.Color != "rose" || !d.On || !strings.Contains(d.Tip, "3 traitées, 2 nouvelles · 40 à traiter") || !strings.Contains(d.Href, "day=2026-12-14") {
		t.Errorf("jour choisi : %+v", d)
	}
	if d := sc.Days[0]; d.On || d.Color != "stone" || strings.Contains(d.Tip, "à traiter") {
		t.Errorf("jour vide : %+v", d)
	}
}
