// Package storetest remplit une base avec un parc réaliste, pour les tests de charge
// et les mesures du dashboard : plusieurs machines (hôte, VM Incus, k3s), des dizaines
// d'images qui partagent une base Debian, des milliers de failles avec leurs textes.
package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Scale décrit la taille du parc généré.
type Scale struct {
	Nodes        int // machines (la première est le principal)
	Images       int // sources distinctes (images)
	Targets      int // conteneurs, répartis sur les machines et les images
	BasePackages int // paquets Debian communs à toutes les images
	AppPackages  int // paquets npm propres à chaque image
	Vulns        int // fiches de failles
	// Clusters : les machines secondaires sont des nœuds k3s, réparties entre ces clusters, et
	// leurs conteneurs des pods (0 : conteneurs Docker partout).
	Clusters int
}

// Realistic correspond à une vingtaine de projets perso et ceux du travail, sur
// quelques machines : de l'ordre de 30 000 constats.
var Realistic = Scale{Nodes: 6, Images: 45, Targets: 150, BasePackages: 260, AppPackages: 700, Vulns: 4000}

// Work est le parc du travail : 20 machines, dont 19 nœuds de 5 clusters k3s, et 600
// cibles. Moins de paquets par image que Realistic : c'est le nombre de cibles et de machines
// qui compte ici (page Projets, vue de flotte), pas celui des constats.
var Work = Scale{Nodes: 20, Images: 60, Targets: 600, BasePackages: 120, AppPackages: 200, Vulns: 3000, Clusters: 5}

// Small sert aux tests rapides.
var Small = Scale{Nodes: 2, Images: 4, Targets: 8, BasePackages: 40, AppPackages: 60, Vulns: 200}

const lorem = "A flaw was found in the parsing routine. When processing a crafted request, an attacker can trigger an out-of-bounds read " +
	"leading to a denial of service or possibly remote code execution. This issue affects versions before the fixed release. " +
	"Users are advised to upgrade. The vulnerability exists because the length field is not validated against the buffer size. "

// Seed remplit st. Le résultat ne dépend que de seed.
func Seed(ctx context.Context, st *store.Store, sc Scale, seed uint64) error {
	sd := &seeder{
		st: st, sc: sc, now: time.Now().UTC(), seen: map[store.PkgKey]bool{},
		r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), //nolint:gosec // G404 : données de test reproductibles, pas de secret
	}
	sd.packages()
	for _, step := range []func(context.Context) error{sd.vulns, sd.matches, sd.targets, sd.intel, sd.triage} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}

// seeder génère le parc, étape par étape (l'ordre des tirages fixe le résultat).
type seeder struct {
	st      *store.Store
	sc      Scale
	r       *rand.Rand
	now     time.Time
	keys    []store.PkgKey // paquets distincts, dans l'ordre d'apparition
	seen    map[store.PkgKey]bool
	sources [][]store.Pkg // paquets de chaque image
	cves    []string
}

type basePkg struct{ eco, name, version string }

// packages : une base Debian commune (versions qui varient un peu d'une image à l'autre)
// et des paquets npm propres à chaque application.
func (sd *seeder) packages() {
	base := make([]basePkg, sd.sc.BasePackages)
	for i := range base {
		base[i] = basePkg{ecoDebian12, fmt.Sprintf("libdeb%03d", i), fmt.Sprintf("1.%d.%d-1", i%7, sd.r.IntN(3))}
	}
	sd.sources = make([][]store.Pkg, sd.sc.Images)
	for img := range sd.sources {
		ps := sd.image(base)
		for _, p := range ps {
			k := store.PkgKey{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
			if !sd.seen[k] {
				sd.seen[k] = true
				sd.keys = append(sd.keys, k)
			}
		}
		sd.sources[img] = ps
	}
}

// image : les paquets d'une image.
func (sd *seeder) image(base []basePkg) []store.Pkg {
	r := sd.r
	ps := make([]store.Pkg, 0, len(base)+sd.sc.AppPackages)
	for _, b := range base {
		v := b.version
		if r.IntN(10) == 0 { // image plus ancienne : autre version
			v = strings.Replace(v, "-1", "-0", 1)
		}
		ps = append(ps, store.Pkg{Ecosystem: b.eco, Name: b.name, Version: v, Location: dpkgStatus})
	}
	for range sd.sc.AppPackages {
		// Les dépendances npm se recoupent beaucoup d'un projet à l'autre.
		n := r.IntN(sd.sc.AppPackages * 3)
		ps = append(ps, store.Pkg{
			Ecosystem: ecoNpm, Name: fmt.Sprintf("npm-lib-%04d", n), Version: fmt.Sprintf("%d.%d.0", n%5, r.IntN(4)),
			Location: npmLock, DevOnly: r.IntN(5) == 0,
		})
	}
	return ps
}

var sevs = []string{osv.Critical, osv.High, osv.High, osv.Medium, osv.Medium, osv.Medium, osv.Low, osv.Low, ""}

// vulns : les fiches de failles.
func (sd *seeder) vulns(ctx context.Context) error {
	r := sd.r
	for i := range sd.sc.Vulns {
		cve := fmt.Sprintf("CVE-%d-%05d", 2018+i%8, i)
		sd.cves = append(sd.cves, cve)
		sev := sevs[r.IntN(len(sevs))]
		score := map[string]float64{osv.Critical: 9.8, osv.High: 7.5, osv.Medium: 5.3, osv.Low: 3.1}[sev]
		details := strings.Repeat(lorem, 2+r.IntN(8))
		if i%11 == 0 {
			details += " This only affects Windows installations."
		}
		id := sd.vulnID(i)
		raw := fmt.Sprintf(`{"id":%q,"summary":"Flaw %d","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`, id, i)
		err := sd.st.UpsertVuln(ctx, store.Vuln{
			ID: id, Summary: fmt.Sprintf("Out-of-bounds read in component %d allows denial of service", i),
			Details: details, Severity: sev, Score: score, CVEs: []string{cve}, Published: sd.now.Add(-time.Duration(r.IntN(900*24)) * time.Hour),
			Modified: sd.now, Raw: raw,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (sd *seeder) vulnID(i int) string {
	if i%3 == 0 {
		return fmt.Sprintf("GHSA-%04x-%04x-%04x", i, i*7, i*13)
	}
	return sd.cves[i]
}

// matches : les paquets Debian ont beaucoup de failles, les paquets npm peu.
func (sd *seeder) matches(ctx context.Context) error {
	r := sd.r
	for _, k := range sd.keys {
		var n int
		switch {
		case k.Ecosystem != ecoNpm && r.IntN(3) == 0:
			n = 1 + r.IntN(8)
		case k.Ecosystem == ecoNpm && r.IntN(25) == 0:
			n = 1 + r.IntN(3)
		}
		pv := make([]store.PkgVuln, 0, n)
		for range n {
			fixed := ""
			if r.IntN(2) == 0 {
				fixed = "9.9.9"
			}
			pv = append(pv, store.PkgVuln{VulnID: sd.vulnID(r.IntN(sd.sc.Vulns)), Fixed: fixed})
		}
		if err := sd.st.SetPackageVulns(ctx, k, dedup(pv)); err != nil {
			return err
		}
	}
	return nil
}

func srcID(node, img int) string { return fmt.Sprintf("node%d/image:sha256-%04d", node, img) }

// targets : un hôte par machine et des conteneurs répartis.
func (sd *seeder) targets(ctx context.Context) error {
	written := map[string]bool{}
	for n := range sd.sc.Nodes {
		node := fmt.Sprintf("node%d", n)
		if n == 0 {
			node = "principal"
		}
		ts := sd.nodeTargets(n, node)
		if err := sd.st.SyncTargets(ctx, node, ts, ""); err != nil {
			return err
		}
		for _, tg := range ts {
			if written[tg.Source] {
				continue
			}
			written[tg.Source] = true
			img, _ := strconv.Atoi(tg.Source[strings.LastIndex(tg.Source, "-")+1:]) // nom fabriqué par Seed
			if err := sd.st.ReplacePackages(ctx, tg.Source, sd.sources[img%len(sd.sources)], ""); err != nil {
				return err
			}
		}
	}
	return nil
}

func (sd *seeder) nodeTargets(n int, node string) []store.Target {
	ts := []store.Target{{ID: node + "/host", Kind: "host", Name: node, Source: srcID(n, 0)}}
	for t := n; t < sd.sc.Targets; t += sd.sc.Nodes {
		img := t % sd.sc.Images
		tg := store.Target{
			ID: fmt.Sprintf("%s/ctr-%03d", node, t), Kind: "container", Name: fmt.Sprintf("app-%03d", t),
			Image: fmt.Sprintf("registry.local/app-%02d:latest", img), Source: srcID(n, img), State: stateRunning,
		}
		if t%4 == 0 {
			tg.CoolifyName, tg.CoolifyProject, tg.CoolifyGit = fmt.Sprintf("projet-%02d", img), fmt.Sprintf("Projet %d", img%12), "git@github.com:me/app.git"
		}
		if t%5 == 0 {
			tg.CoolifyFQDN = fmt.Sprintf("https://app%d.example.org", t)
		}
		if sd.sc.Clusters > 0 && n > 0 {
			ns := fmt.Sprintf("equipe-%d", img%8)
			tg.ID, tg.Name = fmt.Sprintf("%s/container:%s/app-%03d", node, ns, t), fmt.Sprintf("%s/app-%03d", ns, t)
			tg.CoolifyName, tg.CoolifyProject, tg.CoolifyGit, tg.CoolifyFQDN = "", "", "", ""
			tg.Project = ns
			tg.Deploy = &report.Deploy{
				Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Cluster: fmt.Sprintf("k3s-%d", n%sd.sc.Clusters),
				Namespace: ns, Workload: fmt.Sprintf("Deployment/app-%03d", t), Container: "app",
			}
		}
		ts = append(ts, tg)
	}
	return ts
}

// intel : KEV et EPSS.
func (sd *seeder) intel(ctx context.Context) error {
	r := sd.r
	var kev []intel.KEV
	epss := make([]intel.EPSS, 0, len(sd.cves))
	for i, c := range sd.cves {
		if i%97 == 0 {
			kev = append(kev, intel.KEV{CVE: c, Name: "exploited", Ransomware: i%3 == 0})
		}
		epss = append(epss, intel.EPSS{CVE: c, Score: r.Float64() * r.Float64() * r.Float64(), Percentile: r.Float64()})
	}
	if err := sd.st.ReplaceKEV(ctx, kev); err != nil {
		return err
	}
	return sd.st.SaveEPSS(ctx, sd.cves, epss)
}

// triage : quelques décisions de suivi.
func (sd *seeder) triage(ctx context.Context) error {
	for i := range 40 {
		t := fmt.Sprintf("principal/ctr-%03d", (i*sd.sc.Nodes)%max(sd.sc.Targets, 1))
		if err := sd.st.SetTriage(ctx, t, sd.vulnID(sd.r.IntN(sd.sc.Vulns)), store.StatusFalsePositive, "test", time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

func dedup(pv []store.PkgVuln) []store.PkgVuln {
	seen := map[string]bool{}
	var out []store.PkgVuln
	for _, v := range pv {
		if !seen[v.VulnID] {
			seen[v.VulnID] = true
			out = append(out, v)
		}
	}
	return out
}

// ecoNpm : écosystème des paquets d'application générés.
const ecoNpm = "npm"
