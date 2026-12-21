package store

import (
	goflag "flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Les commandes qu'Argonis propose se collent telles quelles dans sh, bash, zsh et fish (fish 4.0,
// celui de Debian 13, compris) : aucune forme propre à bash. Chaque plan calculé par les tests du
// paquet passe par checkPlan (planChecked, posé par TestMain) : ses gestes de toutes sortes
// (hôtes, instances Incus et Proxmox, services, k3s, entretien, sources non lues, flotte de
// référence du budget de bruit). Une forme interdite fait échouer le paquet, avec le geste et la
// commande.

// bashForms : les formes refusées dans une commande, hors des passages entre apostrophes (ce
// qu'un « sh -c '…' » lance est lu par sh, pas par le shell de l'utilisateur).
var bashForms = []struct {
	name string
	re   *regexp.Regexp
}{
	{"groupement { …; }", regexp.MustCompile(`(^|[;&|(]\s*)\{\s|;\s*\}`)},
	{"substitution $( )", regexp.MustCompile(`\$\(`)},
	{"suite d'un sous-shell ( … ) &&", regexp.MustCompile(`\)\s*(&&|\|\|)`)},
	{"redirection &>", regexp.MustCompile(`&>`)},
	{"export A=b", regexp.MustCompile(`(^|[;&|]\s*)export\s+\w+=`)},
	{"test [[ ]]", regexp.MustCompile(`(^|[;&|]\s*)\[\[\s`)},
	{"substitution de processus <( )", regexp.MustCompile(`<\(`)},
}

// proseForms : dans une étape (du texte, où les apostrophes françaises empêchent de repérer les
// passages entre apostrophes), les formes qu'aucune phrase n'écrit.
var proseForms = []string{"groupement { …; }", "redirection &>", "export A=b"}

// bashOnly : les formes propres à bash de la commande c.
func bashOnly(c string, forms []string) []string {
	c = unquoted(c)
	var out []string
	for _, f := range bashForms {
		if (forms == nil || slices.Contains(forms, f.name)) && f.re.MatchString(c) {
			out = append(out, f.name)
		}
	}
	return out
}

// unquoted : c sans ses passages entre apostrophes (remplacés par une espace).
func unquoted(c string) string {
	var b strings.Builder
	in := false
	for _, r := range c {
		switch {
		case r == '\'':
			in = !in
			if !in {
				b.WriteByte(' ')
			}
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

var checked = struct {
	sync.Mutex

	bad   map[string]string // forme et commande → geste
	kinds map[string]int    // genre de geste → commandes vérifiées
	seen  map[string]bool   // morceaux de commande attendus, vus
}{bad: map[string]string{}, kinds: map[string]int{}, seen: map[string]bool{}}

// expected : des commandes que la suite du paquet doit avoir vérifiées (l'instantané des
// instances, la sauvegarde d'un service), pour que le contrôle ne passe pas à vide.
var expected = []string{"incus snapshot show", "pct listsnapshot", "sh -c 'umask 077"}

func checkPlan(p *ActionPlan) {
	checked.Lock()
	defer checked.Unlock()
	for i := range p.Actions {
		a := &p.Actions[i]
		for _, c := range []string{a.Command, a.Verify} {
			if c == "" {
				continue
			}
			checked.kinds[a.Kind]++
			for _, e := range expected {
				checked.seen[e] = checked.seen[e] || strings.Contains(c, e)
			}
			for _, f := range bashOnly(c, nil) {
				checked.bad[f+" : "+c] = a.ID
			}
		}
		for _, st := range a.Steps {
			for _, f := range bashOnly(st, proseForms) {
				checked.bad[f+" (étape) : "+st] = a.ID
			}
		}
	}
}

// runCheckingCommands lance les tests du paquet en vérifiant chaque plan calculé.
func runCheckingCommands(m *testing.M) int {
	planChecked = checkPlan
	code := m.Run()
	planChecked = nil
	checked.Lock()
	defer checked.Unlock()
	if len(checked.bad) > 0 { // dit même quand d'autres tests ont échoué
		keys := make([]string, 0, len(checked.bad))
		for k := range checked.bad {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(os.Stderr, "commande propre à bash (geste %s) : %s\n", checked.bad[k], k)
		}
		return 1
	}
	if code != 0 {
		return code
	}
	// Toute la suite lancée : le contrôle a vu les commandes qui comptent.
	if f := goflag.Lookup("test.run"); f != nil && f.Value.String() == "" && !testing.Short() {
		for _, e := range expected {
			if !checked.seen[e] {
				fmt.Fprintf(os.Stderr, "aucune commande vérifiée ne contient %q : le contrôle des commandes passe à vide\n", e)
				return 1
			}
		}
		for _, k := range []string{ActHost, ActKernel, ActService, ActRestart, ActOSEnd, ActUnread, ActExpose, ActImage, ActRebuild, ActDep, ActDeps} {
			if checked.kinds[k] == 0 {
				fmt.Fprintf(os.Stderr, "aucune commande vérifiée pour les gestes %s\n", k)
				return 1
			}
		}
	}
	return 0
}

func TestBashOnly(t *testing.T) {
	for c, want := range map[string]string{
		"{ incus snapshot show a b >/dev/null 2>&1 || incus snapshot create a b; } && incus exec a -- sh -c 'apt update'": "groupement { …; }",
		"echo $(date)":                    "substitution $( )",
		"(cd /srv && make) && echo fini":  "suite d'un sous-shell ( … ) &&",
		"apt upgrade &> /tmp/log":         "redirection &>",
		"export KUBECONFIG=/x && kubectl": "export A=b",
		"[[ -f x ]] && rm x":              "test [[ ]]",
		"diff <(ls a) <(ls b)":            "substitution de processus <( )",
	} {
		if got := bashOnly(c, nil); !slices.Contains(got, want) {
			t.Errorf("%q : %v, attendu %q", c, got, want)
		}
	}
	for _, c := range []string{
		"incus snapshot show a b >/dev/null 2>&1 || incus snapshot create a b && incus exec a -- sh -c 'apt update && apt upgrade -y'",
		"sh -c 'umask 077 && sudo -u postgres pg_dumpall > pg-15-$(date +%F).sql'",
		"docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' bridge",
		"KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get nodes",
		"pct listsnapshot 105 | grep -qw x || pct snapshot 105 x && pct exec 105 -- sh -c 'apt update'",
	} {
		if got := bashOnly(c, nil); len(got) > 0 {
			t.Errorf("%q : %v, attendu aucune forme", c, got)
		}
	}
}

// La commande d'un geste d'instance, lancée pour de vrai dans chaque shell présent, incus
// remplacé par un script : l'instantané absent est pris puis le geste part ; déjà là, il est
// gardé et le geste part ; sa prise ratée, le geste ne part pas.
func TestGuestSnapshotRunsInEveryShell(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "web"}
	cmd := snapshotCommands(d, "avant-argonis-x").take + " && incus exec web -- geste"
	for _, sh := range []string{"sh", "bash", "zsh", "fish"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			continue
		}
		for _, c := range []struct {
			show, create string // codes de sortie du faux incus
			want         string
		}{
			{"1", "0", "snapshot-show snapshot-create exec-web"},
			{"0", "0", "snapshot-show exec-web"},
			{"1", "1", "snapshot-show snapshot-create"},
		} {
			dir := t.TempDir()
			script := "#!/bin/sh\necho \"$1-$2\" >> " + dir + "/log\ncase \"$1 $2\" in\n" +
				"\"snapshot show\") exit " + c.show + ";;\n\"snapshot create\") exit " + c.create + ";;\nesac\nexit 0\n"
			if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			run := exec.CommandContext(t.Context(), path, "-c", cmd)
			run.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			_ = run.Run() // le code de sortie suit le dernier maillon ; le journal dit ce qui a tourné
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			if got := strings.Join(strings.Fields(string(log)), " "); got != c.want {
				t.Errorf("%s, show %s create %s : %q, attendu %q (%s)", sh, c.show, c.create, got, c.want, cmd)
			}
		}
	}
}
