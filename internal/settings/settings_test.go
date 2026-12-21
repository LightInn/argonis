package settings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	st := storetest.Open(t)
	return st
}

var base = config.Config{NotifyMin: "urgent", ScanInterval: time.Hour, MatchInterval: 30 * time.Minute, KEVURL: "", EPSSURL: ""}

func TestApplyOverridesEnvAndClearRestores(t *testing.T) {
	st, ctx := open(t), context.Background()
	v, err := Apply(ctx, st, base, Change{Set: map[string]string{
		"alerts.min": "haute", "scan.interval": "30m", "connectors.kev": "false", "updates.auto": "true",
		"alerts.webhooks": "https://discord.com/api/webhooks/1/abc\nhttps://ntfy.sh/topic",
	}})
	if err != nil {
		t.Fatal(err)
	}
	loaded, _ := Load(ctx, st)
	if loaded.Encode() != v.Encode() {
		t.Fatal("les réglages n'ont pas été enregistrés")
	}
	eff, err := Effective(base, loaded)
	if err != nil {
		t.Fatal(err)
	}
	if eff.NotifyMin != "haute" || eff.ScanInterval != 30*time.Minute || eff.KEVURL != "off" || !eff.AutoUpdate {
		t.Errorf("effectif : %+v", eff)
	}
	if !strings.HasPrefix(eff.Webhooks, "discord:") || !strings.Contains(eff.Webhooks, "\nntfy:") {
		t.Errorf("webhooks normalisés : %q", eff.Webhooks)
	}
	if _, err := Apply(ctx, st, base, Change{Clear: []string{"alerts.min", "scan.interval"}}); err != nil {
		t.Fatal(err)
	}
	loaded, _ = Load(ctx, st)
	eff, _ = Effective(base, loaded)
	if eff.NotifyMin != "urgent" || eff.ScanInterval != time.Hour {
		t.Errorf("retour à l'environnement : %+v", eff)
	}
}

func TestApplyRejectsInvalidAndStoresNothing(t *testing.T) {
	st, ctx := open(t), context.Background()
	for _, c := range []Change{
		{Set: map[string]string{"alerts.min": "critique"}},
		{Set: map[string]string{"scan.interval": "10s"}},
		{Set: map[string]string{"scan.interval": "bientôt"}},
		{Set: map[string]string{"alerts.webhooks": "pas-une-adresse"}},
		{Set: map[string]string{"connectors.coolify_url": "ftp://x"}},
		{Set: map[string]string{"inconnu": "1"}},
		{Set: map[string]string{"connectors.coolify_url": "https://coolify.exemple.fr"}}, // sans jeton
		{Clear: []string{"inconnu"}},
	} {
		if _, err := Apply(ctx, st, base, c); err == nil {
			t.Errorf("accepté à tort : %+v", c)
		}
	}
	if v, _ := Load(ctx, st); len(v) != 0 {
		t.Errorf("rien ne devait être enregistré : %v", v)
	}
	// L'environnement fournit déjà le jeton : l'adresse seule devient valide.
	withTok := base
	withTok.CoolifyToken = "tok"
	if _, err := Apply(ctx, st, withTok, Change{Set: map[string]string{"connectors.coolify_url": "https://coolify.exemple.fr/"}}); err != nil {
		t.Errorf("adresse avec jeton d'environnement : %v", err)
	}
}

func TestViewNeverLeaksSecrets(t *testing.T) {
	v := Values{
		"alerts.webhooks":          "discord:https://discord.com/api/webhooks/123/SECRETTOKEN",
		"connectors.coolify_url":   "https://c.example.fr",
		"connectors.coolify_token": "SUPERSECRET",
	}
	items := View(base, v)
	var sb strings.Builder
	for _, c := range items {
		sb.WriteString(c.Value + c.Hint)
		for _, h := range c.Hosts {
			sb.WriteString(h.Host)
		}
	}
	out := sb.String()
	if strings.Contains(out, "SECRETTOKEN") || strings.Contains(out, "SUPERSECRET") || strings.Contains(out, "webhooks/123") {
		t.Errorf("secret exposé : %q", out)
	}
	for _, c := range items {
		if c.Key == "alerts.webhooks" && (!c.Set || len(c.Hosts) != 1 || c.Hosts[0].Host != "discord.com") {
			t.Errorf("destinations : %+v", c)
		}
		if c.Key == "connectors.coolify_token" && (!c.Set || c.Source != "réglage") {
			t.Errorf("jeton : %+v", c)
		}
	}
}

func TestWebhooksAddToEnvironmentAndDrop(t *testing.T) {
	st, ctx := open(t), context.Background()
	b := base
	b.Webhooks = "https://hooks.slack.com/services/ENV/SECRET"
	for _, u := range []string{"https://discord.com/api/webhooks/1/a", "https://ntfy.sh/mon-sujet"} {
		if _, err := Apply(ctx, st, b, Change{Append: map[string]string{"alerts.webhooks": u}}); err != nil {
			t.Fatal(err)
		}
	}
	stored, _ := Load(ctx, st)
	eff, err := Effective(b, stored)
	if err != nil {
		t.Fatal(err)
	}
	hooks, _ := notifyParse(eff.Webhooks)
	if hooks != 3 {
		t.Fatalf("env + 2 ajoutées = 3 destinations, trouvé %d (%q)", hooks, eff.Webhooks)
	}
	// Vue fusionnée : la destination d'environnement est verrouillée, les autres se retirent par position.
	pub := View(b, stored)
	merged := Merge(pub, stored)
	var hs []Hook
	for _, c := range merged {
		if c.Key == "alerts.webhooks" {
			hs = c.Hosts
		}
	}
	if len(hs) != 3 || !hs[0].Managed || hs[1].Managed || hs[1].Host != "discord.com" || hs[2].Index != 1 {
		t.Fatalf("vue : %+v", hs)
	}
	if _, err := Apply(ctx, st, b, Change{Drop: map[string][]int{"alerts.webhooks": {hs[1].Index}}}); err != nil {
		t.Fatal(err)
	}
	stored, _ = Load(ctx, st)
	if strings.Contains(stored["alerts.webhooks"], "discord") || !strings.Contains(stored["alerts.webhooks"], "ntfy.sh") {
		t.Errorf("retrait : %q", stored["alerts.webhooks"])
	}
	// Retirer la dernière vide le réglage.
	if _, err := Apply(ctx, st, b, Change{Drop: map[string][]int{"alerts.webhooks": {0}}}); err != nil {
		t.Fatal(err)
	}
	if stored, _ = Load(ctx, st); len(stored) != 0 {
		t.Errorf("liste vide attendue : %v", stored)
	}
}

func TestMergeShowsFreshChangesBeforeReload(t *testing.T) {
	published := View(base, Values{}) // ce que le collecteur a publié avant la modification
	for _, c := range Merge(published, Values{"alerts.min": "moyenne"}) {
		if c.Key == "alerts.min" && (c.Value != "moyenne" || c.Source != "réglage") {
			t.Errorf("modification non visible : %+v", c)
		}
	}
}

func notifyParse(s string) (int, error) {
	n := 0
	for _, l := range splitLines(s) {
		if l != "" {
			n++
		}
	}
	return n, nil
}

func TestEffectiveOwnImages(t *testing.T) {
	b := config.Config{OwnImages: "ghcr.io/moi/*"}
	v := Values{"origin.own_images": "harbor.tools.rhzmatik.com/library/*\n\n  \nharbor.tools.rhzmatik.com/library/*\n"}
	got, err := Effective(b, v)
	if err != nil {
		t.Fatal(err)
	}
	pats := strings.FieldsFunc(got.OwnImages, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' })
	want := []string{"ghcr.io/moi/*", "harbor.tools.rhzmatik.com/library/*"}
	if strings.Join(pats, "|") != strings.Join(want, "|") {
		t.Fatalf("motifs = %v, attendu %v", pats, want)
	}
	if valueOf("origin.own_images", got) != "ghcr.io/moi/*\nharbor.tools.rhzmatik.com/library/*" {
		t.Fatalf("valueOf = %q", valueOf("origin.own_images", got))
	}
	if _, ok := Lookup("origin.own_images"); !ok {
		t.Fatal("réglage absent de Fields")
	}
}

func TestEffectiveOwnImagesEmptyKeepsEnvironment(t *testing.T) {
	got, err := Effective(config.Config{OwnImages: "ghcr.io/moi/*"}, Values{"origin.own_images": "  \n"})
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnImages != "ghcr.io/moi/*" {
		t.Fatalf("un réglage vide ne doit rien ajouter (motif vide = tout développé) : %q", got.OwnImages)
	}
}

// Le dashboard lit un instantané en cache : enregistrer la commande d'un hôte doit
// se voir tout de suite dans l'action, pas au prochain inventaire.
func TestApplyHostCommandsInvalidatesActions(t *testing.T) {
	st, ctx := open(t), context.Background()
	st.EnableReadCache(time.Hour, 1)
	if err := st.ReplacePackages(ctx, "host:vps1", []store.Pkg{{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/host", Kind: "host", Name: "vps1", Source: "host:vps1"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "USN-sudo", Severity: "HIGH", Score: 7.8}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}, []store.PkgVuln{{VulnID: "USN-sudo", Fixed: "1.9.1"}}); err != nil {
		t.Fatal(err)
	}
	cmd := func() string {
		plan, err := st.Actions(ctx, "", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range plan.Actions {
			if a.Kind == store.ActHost {
				return a.Command
			}
		}
		return ""
	}
	if got := cmd(); !strings.Contains(got, "apt") {
		t.Fatalf("avant réglage : %q", got)
	}
	if _, err := Apply(ctx, st, base, Change{Set: map[string]string{"host.update_commands": "vps1=./cli.sh host upgrade"}}); err != nil {
		t.Fatal(err)
	}
	if got := cmd(); got != "./cli.sh host upgrade" {
		t.Fatalf("après réglage : %q (instantané périmé ?)", got)
	}
}

func TestValidateHostCommands(t *testing.T) {
	f, _ := Lookup("host.update_commands")
	if _, err := Validate(f, "infra=./cli.sh host upgrade\n# note\n\n*=ansible-playbook x.yaml -e a=b"); err != nil {
		t.Fatalf("valide refusé : %v", err)
	}
	for _, bad := range []string{"infra ./cli.sh host upgrade", "=cmd", "cible="} {
		if _, err := Validate(f, bad); err == nil {
			t.Errorf("%q devrait être refusé : une ligne ignorée en silence laisse apt en place sans le dire", bad)
		}
	}
}

func intrusionDefaults() config.Config {
	return config.Config{IntrusionEvery: 24 * time.Hour, IntrusionHour: 3, IntrusionAlertMin: "haute"}
}

func TestEffectiveIntrusionDefaults(t *testing.T) {
	got, err := Effective(intrusionDefaults(), nil)
	if err != nil || got.IntrusionEvery != 24*time.Hour || got.IntrusionHour != 3 || got.IntrusionAlertMin != "haute" {
		t.Fatalf("%+v %v", got, err)
	}
	for k, want := range map[string]string{"intrusion.interval": "24h0m0s", "intrusion.hour": "3", "intrusion.alert_min": "haute"} {
		if v := valueOf(k, got); v != want {
			t.Errorf("valueOf(%s) = %q, attendu %q", k, v, want)
		}
		if _, ok := Lookup(k); !ok {
			t.Errorf("%s absent de Fields", k)
		}
	}
}

func TestEffectiveIntrusionOverrides(t *testing.T) {
	got, err := Effective(intrusionDefaults(), Values{"intrusion.interval": "12h", "intrusion.hour": "23", "intrusion.alert_min": "critique"})
	if err != nil || got.IntrusionEvery != 12*time.Hour || got.IntrusionHour != 23 || got.IntrusionAlertMin != "critique" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestEffectiveIntrusionOff(t *testing.T) {
	got, err := Effective(intrusionDefaults(), Values{"intrusion.interval": "off"})
	if err != nil || got.IntrusionEvery != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	if v := valueOf("intrusion.interval", got); v != "off" {
		t.Fatalf("valueOf = %q", v)
	}
}

func TestValidateIntrusion(t *testing.T) {
	cases := []struct {
		key, in string
		ok      bool
	}{
		{"intrusion.interval", "off", true},
		{"intrusion.interval", "24h", true},
		{"intrusion.interval", "1h", true},
		{"intrusion.interval", "30m", false},
		{"intrusion.interval", "abc", false},
		{"intrusion.hour", "0", true},
		{"intrusion.hour", "23", true},
		{"intrusion.hour", "24", false},
		{"intrusion.hour", "-1", false},
		{"intrusion.hour", "abc", false},
		{"intrusion.alert_min", "critique", true},
		{"intrusion.alert_min", "haute", true},
		{"intrusion.alert_min", "moyenne", true},
		{"intrusion.alert_min", "urgent", false},
	}
	for _, c := range cases {
		f, ok := Lookup(c.key)
		if !ok {
			t.Fatalf("%s absent", c.key)
		}
		if _, err := Validate(f, c.in); (err == nil) != c.ok {
			t.Errorf("Validate(%s, %q) : err = %v, attendu ok=%v", c.key, c.in, err, c.ok)
		}
	}
}

func TestConnectorSettings(t *testing.T) {
	st, ctx := open(t), context.Background()
	b := base
	b.BumpRepos = "env=https://github.com/x/env.git"
	v, err := Apply(ctx, st, b, Change{Set: map[string]string{
		"connectors.repos":        "infra=https://github.com/rhyzom-io/infra.git@main\ngithub:rhyzom-io/*\n# commentaire\n",
		"connectors.github_token": "ghp_SECRETREAD", "connectors.pr_interval": "30m",
		"connectors.repo_map": "fluxcd:apps/overlays/prod/=*prod*",
	}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Effective(b, v)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BumpRepos != "infra=https://github.com/rhyzom-io/infra.git@main\ngithub:rhyzom-io/*" {
		t.Errorf("un réglage remplace la variable d'environnement : %q", cfg.BumpRepos)
	}
	if cfg.GitHubReadToken != "ghp_SECRETREAD" || cfg.PRInterval != 30*time.Minute || cfg.RepoMap != "fluxcd:apps/overlays/prod/=*prod*" {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestConnectorSettingsRejectInvalid(t *testing.T) {
	st, ctx := open(t), context.Background()
	for _, set := range []map[string]string{
		{"connectors.pr_interval": "2s"},
		{"connectors.pr_interval": "bientôt"},
		{"connectors.repos": "infra"},
		{"connectors.repos": "github:"},
		{"connectors.repos": "infra=https://ghp_x@github.com/o/r.git"}, // jeton dans l'adresse
		{"connectors.repo_map": "sans-signe-egal"},
	} {
		if _, err := Apply(ctx, st, base, Change{Set: set}); err == nil {
			t.Errorf("accepté à tort : %v", set)
		}
	}
	if _, err := Apply(ctx, st, base, Change{Set: map[string]string{"connectors.pr_interval": "off"}}); err != nil {
		t.Errorf("off doit être accepté : %v", err)
	}
}

func TestConnectorTokenNeverLeaks(t *testing.T) {
	v := Values{"connectors.github_token": "ghp_SECRETREAD", "connectors.repos": "infra=https://github.com/o/r.git"}
	var sb strings.Builder
	for _, c := range View(base, v) {
		sb.WriteString(c.Value + c.Hint)
	}
	if strings.Contains(sb.String(), "ghp_SECRETREAD") {
		t.Errorf("jeton exposé : %q", sb.String())
	}
}

// Final #9 : un identifiant glissé dans l'URL d'un dépôt (par l'environnement) ne sort jamais.
func TestRepoURLUserinfoNeverLeaks(t *testing.T) {
	base := config.Config{BumpRepos: "infra=https://oauth2:glpat-SECRET@gitlab.com/o/infra.git@main"}
	b, _ := json.Marshal(View(base, Values{}))
	if strings.Contains(string(b), "glpat-SECRET") {
		t.Fatalf("identifiant exposé : %s", b)
	}
	if !strings.Contains(string(b), "gitlab.com/o/infra.git") {
		t.Fatalf("le dépôt doit rester lisible : %s", b)
	}
}

func TestOpenPRSettings(t *testing.T) {
	ctx := context.Background()
	// Désactivé par défaut, même avec un jeton.
	cur := View(config.Config{GitHubWriteToken: "ghp_WRITE"}, Values{})
	if on, why := OpenPRStatus(cur); on || !strings.Contains(why, "désactivée") {
		t.Errorf("par défaut : %v %q", on, why)
	}
	// Activé sans jeton : dit lequel manque et quels droits donner.
	cur = View(config.Config{}, Values{"connectors.open_pr": "true"})
	if on, why := OpenPRStatus(cur); on || !strings.Contains(why, "Pull requests") {
		t.Errorf("sans jeton : %v %q", on, why)
	}
	st := open(t)
	v, err := Apply(ctx, st, base, Change{Set: map[string]string{"connectors.open_pr": "true", "connectors.github_write_token": "ghp_SECRETWRITE"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := Effective(base, v)
	if !cfg.OpenPR || cfg.GitHubWriteToken != "ghp_SECRETWRITE" {
		t.Errorf("cfg = %+v", cfg)
	}
	cur = View(base, v)
	if on, why := OpenPRStatus(cur); !on {
		t.Errorf("prêt : %q", why)
	}
	b, _ := json.Marshal(cur)
	if strings.Contains(string(b), "ghp_SECRETWRITE") {
		t.Errorf("jeton d'écriture exposé : %s", b)
	}
	// L'aide dit les permissions exactes.
	f, _ := Lookup("connectors.github_write_token")
	for _, w := range []string{"Contents : Read and write", "Pull requests : Read and write"} {
		if !strings.Contains(f.Help, w) {
			t.Errorf("aide sans %q", w)
		}
	}
}

func TestPatchAlertsSetting(t *testing.T) {
	b := base
	b.NotifyPatch = true
	eff, err := Effective(b, Values{})
	if err != nil || !eff.NotifyPatch {
		t.Fatalf("activé par défaut : %+v %v", eff.NotifyPatch, err)
	}
	if eff, err = Effective(b, Values{"alerts.patch": "false"}); err != nil || eff.NotifyPatch {
		t.Errorf("désactivé par réglage : %+v %v", eff.NotifyPatch, err)
	}
}

// Le jeton d'une forge ne part jamais en clair : http:// n'est accepté que vers cette machine.
func TestForgeURLIsHTTPS(t *testing.T) {
	f, ok := Lookup("connectors.forge_url")
	if !ok {
		t.Fatal("connectors.forge_url absent")
	}
	for in, ok := range map[string]bool{
		"https://gitlab.com":         true,
		"https://codeberg.org/":      true,
		"http://localhost:3000":      true,
		"http://127.0.0.1:8080":      true,
		"http://gitlab.exemple.fr":   false,
		"http://192.168.1.10":        false,
		"https://x:glpat@gitlab.com": false,
		"https://gitlab.com/api/v4":  false,
		"ftp://gitlab.com":           false,
		"gitlab.com":                 false,
	} {
		if _, err := Validate(f, in); (err == nil) != ok {
			t.Errorf("Validate(%q) : err = %v, attendu ok=%v", in, err, ok)
		}
	}
}
