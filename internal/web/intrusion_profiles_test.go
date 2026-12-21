package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Mise en route sur des machines neuves types : combien de lignes relire avant de valider, et
// pourquoi chacune est montrée. Ce qui vient de la distribution, de Docker, de Coolify, de k3s
// ou de cloud-init est reconnu « d'origine », avec sa provenance.
func TestIntrusionProfilesOnboarding(t *testing.T) {
	// Au plus, à regarder : comptes, droits d'administration, clés sans provenance, connexions
	// et ports ouverts à tout le réseau. Aucun fichier de la distribution ni des outils.
	most := map[string]int{"debian13": 8, "debian13-cloud": 5, "ubuntu2404": 9, "coolify": 11, "k3s": 13}
	for _, p := range intrusiontest.Profiles() {
		t.Run(p.Name, func(t *testing.T) {
			st := storetest.Open(t)
			ctx := context.Background()
			if err := intrusiontest.Pass(ctx, st, p.Name, p.Build(), time.Now()); err != nil {
				t.Fatal(err)
			}
			nodes, _ := st.IntrusionNodes(ctx, store.WholeFleet)
			if r := nodes[0].LastRun; r == nil || !r.OK || len(r.Unreadable) != 0 {
				t.Fatalf("passage : %+v", r)
			}
			pend, _ := st.PendingBaseline(ctx, p.Name)
			review, expected := store.SplitPending(pend)
			rows := groupReview(review, "")
			var b strings.Builder
			for _, r := range rows {
				fmt.Fprintf(&b, "  %s — %s. Si ce n'est pas vous : %s.\n", r.Title, r.Reason, r.Hint)
			}
			t.Logf("%s : %d attendus, %d à regarder en %d lignes\n%s", p.Title, len(expected), len(review), len(rows), b.String())
			if len(review) > most[p.Name] {
				t.Errorf("%d à regarder, %d au plus", len(review), most[p.Name])
			}
			for _, r := range rows {
				if r.Hint == "" {
					t.Errorf("%s : rien ne dit que faire si ce n'est pas vous", r.Title)
				}
			}
			for _, e := range review {
				if e.Check == "demarrage" || e.Check == "sudoers" || e.Check == "cron" || e.Check == "systemd" {
					t.Errorf("fichier à regarder sur une machine neuve : %s (%s)", e.Path, e.Reason)
				}
			}
		})
	}
}

// Mise en route par lots : pour chaque profil, neuf ou déjà rempli, combien de lignes à la
// première validation (lots cochés d'avance, puis éléments à regarder un par un). Ce qui reste
// seul donne un accès : clé, sudoers, compte, groupe qui a des membres, PAM, sshd, ou un port
// ouvert qu'aucun conteneur ne publie.
func TestIntrusionProfilesLots(t *testing.T) {
	// Lignes au plus (lots + seuls), et seuls au plus.
	budget := map[string][2]int{
		"debian13": {8, 6}, "debian13-cloud": {5, 3}, "ubuntu2404": {9, 7}, "coolify": {10, 7}, "k3s": {13, 11}, "rempli": {20, 11},
		// Serveurs d'hébergeur aux comptes réels : moins de 15 lignes, comme le demande une
		// mise en route ; seuls restent root, debian (sudo, adm), postgres et ses groupes.
		"debian12-hebergeur": {10, 8}, "debian13-hebergeur": {10, 8},
	}
	for _, p := range append(append(intrusiontest.Profiles(), intrusiontest.Filled()...), intrusiontest.HostingProfiles()...) {
		t.Run(p.Name, func(t *testing.T) {
			st := storetest.Open(t)
			ctx := context.Background()
			if err := intrusiontest.Pass(ctx, st, p.Name, p.Build(), time.Now()); err != nil {
				t.Fatal(err)
			}
			pend, _ := st.PendingBaseline(ctx, p.Name)
			var b strings.Builder
			lots, singles, inLots := 0, 0, 0
			for _, l := range store.PendingLots(pend) {
				kind := "lot "
				if l.Single {
					kind, singles = "seul", singles+1
					e := l.Entries[0]
					access := e.Check == "comptes" || e.Check == "cles-ssh" || e.Check == "sudoers" || e.Check == "ports" ||
						strings.HasPrefix(e.Path, "/etc/pam.d/") || strings.HasPrefix(e.Path, "/etc/ssh/sshd_config")
					if !access {
						t.Errorf("seul sans donner d'accès : %s (%s)", l.Title, l.Contains)
					}
				} else {
					lots++
					inLots += len(l.Entries)
				}
				fmt.Fprintf(&b, "  %s %3d  %s — %s\n", kind, len(l.Entries), l.Title, l.Contains)
			}
			review, _ := store.SplitPending(pend)
			t.Logf("%s : %d éléments, %d en %d lots, %d seuls : %d lignes (avant les lots : %d à regarder en %d lignes)\n%s",
				p.Title, len(pend), inLots, lots, singles, lots+singles, len(review), len(groupReview(review, "")), b.String())
			if most := budget[p.Name]; lots+singles > most[0] || singles > most[1] {
				t.Errorf("%d lignes dont %d seules, au plus %d dont %d", lots+singles, singles, most[0], most[1])
			}
		})
	}
}

// Le serveur du propriétaire, déjà rempli : la page dit « 191 éléments en 9 lots, à valider
// d'un clic ; 11 à regarder un par un ». Les lots sont cochés d'avance ; une connexion apparue
// entre l'affichage et le clic refuse son lot. Validés, ils laissent le reste en attente sans
// empêcher la surveillance : le sudoers laissé de côté qui change signale, une tâche qui
// apparaît aussi, et rien d'autre.
func TestIntrusionFilledServerLots(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	day := time.Now().Add(-24 * time.Hour)
	m := intrusiontest.FilledServer()
	if err := intrusiontest.Pass(ctx, st, "srv-a", m, day); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"191 éléments en 9 lots, à valider d'un clic ; 11 éléments à regarder un par un", // le port 22 (IPv4 et IPv6) : une ligne
		"22 ports publiés par Docker, de 11 conteneurs", "Connexions SSH de alice depuis 6 adresses",
		"<code>dpkg --verify bash-completion cron-daemon-common logrotate</code>",
		"3 fichiers écrits sur place dans /etc/systemd/system", "3 groupes sans membre ni droit",
		"version précédente livrée par le paquet openssh-server, non modifiée", // preuve d'ucf, dans le lot d'origine
		"Fichier sudoers : /etc/sudoers.d/alice", intrusiontest.KeyFingerprint(intrusiontest.DeployKey),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	checked := lotValues(body, true)
	if len(checked) != 9 || len(lotValues(body, false)) != 20 {
		t.Fatalf("%d lots cochés sur %d cases, 9 sur 20 attendus", len(checked), len(lotValues(body, false)))
	}
	// alice se connecte depuis une septième adresse avant le clic : son lot n'est plus celui vu.
	m.JournalLines = append(m.JournalLines, "Accepted publickey for alice from 203.0.113.99 port 51022 ssh2: ED25519 "+intrusiontest.KeyFingerprint(intrusiontest.AdminKey))
	if err := intrusiontest.Pass(ctx, st, "srv-a", m, day.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"node": {"srv-a"}, "lots": {"1"}, "lot": checked}
	// Le refus se dit près du bouton (app.js, data-said) et la page se relit.
	if w := post(t, h, "/intrusions/validate", form, true); w.Code != http.StatusConflict || w.Header().Get("HX-Refresh") != "true" ||
		!strings.Contains(w.Body.String(), "Le lot « Connexions SSH de alice depuis 7 adresses » a changé depuis l'affichage : rien n'est validé") {
		t.Fatalf("lot changé : %d %s", w.Code, w.Body)
	}
	if nodes, _ := st.IntrusionNodes(ctx, store.WholeFleet); nodes[0].Monitored {
		t.Fatal("rien ne doit être validé quand un lot a changé")
	}
	if w := post(t, h, "/intrusions/validate", url.Values{"node": {"srv-a"}, "lots": {"1"}}, true); w.Code != http.StatusBadRequest || w.Header().Get("HX-Refresh") != "" {
		t.Fatalf("rien de coché : %d, le message doit rester à l'écran", w.Code)
	}
	_, body, _ = get(t, h, "GET", "/intrusions", nil)
	form["lot"] = lotValues(body, true)
	if !strings.Contains(body, `data-said="m:srv-a"`) || !strings.Contains(body, `data-said-home="m:srv-a"`) {
		t.Fatal("le formulaire des lots et sa machine doivent recevoir le message du serveur")
	}
	// 192 éléments : la septième adresse d'alice est venue s'ajouter.
	if w := post(t, h, "/intrusions/validate", form, true); w.Code != http.StatusOK || w.Header().Get("HX-Refresh") != "true" ||
		w.Body.String() != "9 lots validés : 192 éléments ; 11 restent à regarder." {
		t.Fatalf("validation des lots : %d %q", w.Code, w.Body)
	}
	nodes, _ := st.IntrusionNodes(ctx, store.WholeFleet)
	if n := nodes[0]; !n.Monitored || n.Validated || n.Pending != 12 {
		t.Fatalf("surveillée, 12 éléments en attente (11 lignes) attendus : %+v", n)
	}
	_, body, _ = get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{"surveillée, 11 à relire", "Surveillée : ce qui attend encore signale s'il change", "11 éléments à regarder un par un"} {
		if !strings.Contains(body, want) {
			t.Errorf("après validation partielle, page sans %q", want)
		}
	}
	if strings.Contains(body, "<h4>À regarder un par un</h4>") {
		t.Error("sans lot, le titre « à regarder un par un » ne se répète pas")
	}
	m.Files["/etc/sudoers.d/alice"] += "deploy ALL=(ALL) NOPASSWD: ALL\n"
	m.Files["/etc/cron.d/miner"] = "*/5 * * * * root /usr/local/bin/xmrig\n"
	if err := intrusiontest.Pass(ctx, st, "srv-a", m, time.Now()); err != nil {
		t.Fatal(err)
	}
	sigs, _ := st.IntrusionSignals(ctx, store.WholeFleet, "srv-a", false)
	got := map[string]string{}
	for _, g := range sigs {
		got[g.Key] = g.Change
	}
	if len(got) != 2 || got["sudoers:/etc/sudoers.d/alice"] != "modified" || got["cron:/etc/cron.d/miner"] != "added" {
		t.Fatalf("signaux : %v", got)
	}
}

// Sur un vrai serveur d'hébergeur, chaque compte système (nologin, false ou sync ; « * », « ! »
// ou « !* » ; uid sous 1000) est d'origine, et son groupe aussi : aucun ne se relit seul avec
// « usermod -L ». Ne restent à regarder que les comptes qui ouvrent une session.
func TestHostingSystemAccountsExpected(t *testing.T) {
	login := map[string]bool{"user:root": true, "user:debian": true, "user:postgres": true}
	for _, p := range intrusiontest.HostingProfiles() {
		t.Run(p.Name, func(t *testing.T) {
			st := storetest.Open(t)
			ctx := context.Background()
			if err := intrusiontest.Pass(ctx, st, p.Name, p.Build(), time.Now()); err != nil {
				t.Fatal(err)
			}
			pend, _ := st.PendingBaseline(ctx, p.Name)
			review, expected := store.SplitPending(pend)
			for _, e := range review {
				if e.Check == "comptes" && strings.HasPrefix(e.Key, "user:") && !login[e.Key] {
					t.Errorf("compte système à regarder : %s (%s)", e.Key, e.Reason)
				}
			}
			if len(expected) < 60 {
				t.Errorf("%d éléments d'origine seulement", len(expected))
			}
		})
	}
}
