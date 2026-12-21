package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Services de l'hôte (voir internal/services) : ce qui tourne directement sur une machine,
// sa version, ses adresses d'écoute, et la fin de support de sa branche (endoflife.date, mise
// en cache par le collecteur comme KEV et EPSS).
const servicesSchema = `
CREATE TABLE IF NOT EXISTS services (
	target_id TEXT NOT NULL,
	name TEXT NOT NULL,
	package TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	ecosystem TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT '',
	listen TEXT NOT NULL DEFAULT '',
	public INTEGER NOT NULL DEFAULT 0,
	vendor INTEGER NOT NULL DEFAULT 0,
	binaries TEXT NOT NULL DEFAULT '',
	exe TEXT NOT NULL DEFAULT '',
	version_from TEXT NOT NULL DEFAULT '',
	config TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (target_id, name, package, version)
);
CREATE TABLE IF NOT EXISTS eol_cycles (
	product TEXT NOT NULL,
	cycle TEXT NOT NULL,
	eol TEXT NOT NULL DEFAULT '',
	latest TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (product, cycle)
);
`

// FeedEOL : nom de la source des fins de support dans la table feeds.
const FeedEOL = "eol"

// HostService est un service installé sur une machine, tel qu'enregistré.
type HostService struct {
	TargetID string
	Name     string // produit du catalogue (postgresql…)
	Label    string // nom affiché (PostgreSQL)
	Category string // db, cache, web, proxy, ssh, kube
	Version  string // version amont ("" : inconnue)
	// Cluster : le cluster Kubernetes dont la machine est un nœud (NodeCluster). Le geste de k3s
	// se fait alors par cluster, tous nœuds réunis.
	Cluster   string
	Package   string // paquet binaire du serveur
	Source    string // nom du paquet pour OSV : les failles de ce paquet sont celles du service
	Ecosystem string
	State     string   // running, stopped ou "" (inconnu)
	Listen    []string // adresses TCP en écoute
	Public    bool     // écoute sur toutes les interfaces ou une adresse publique
	// Unsure : public, mais sur une machine sans adresse publique (hors cloud à NAT 1:1) : le
	// geste de sa base est « Vérifier » plutôt que « Fermer ». Public reste vrai, mais ses
	// constats ne sont pas exposés : une exposition non prouvée ne rend ni urgent ni alerté
	// (voir exposition.go et exposedSure).
	Unsure bool
	// dismissed : la machine est décidée « pas exposée » (exposure_decision.go) : Public reste
	// vrai, mais ses constats ne sont pas exposés.
	dismissed bool
	Vendor    bool     // paquet du dépôt de l'éditeur, hors distribution
	Binaries  []string // paquets binaires installés de la source : ceux que le geste met à jour
	// Serveur sans paquet (installé à la main) : son binaire, et d'où vient sa version
	// (services.FromPath, services.FromBinary ; "" avec une version vide : inconnue).
	Exe         string
	VersionFrom string
	// Config : emplacements de la configuration et réglages dangereux (services.ReadConfig),
	// nil sans fichier lu.
	Config *report.ServiceConfig
	// Backup : la sauvegarde trouvée sur la machine (services.FindBackups) ; nil : non cherchée.
	Backup *report.Backup

	// Fin de support (vide sans données : source coupée, produit inconnu d'endoflife.date).
	Branch string    // branche de la version (« 15 », « 7.0 »)
	Latest string    // dernière version publiée de la branche
	EOL    time.Time // fin de support de la branche (zéro : pas de date)
	Ended  bool      // la branche n'est plus maintenue
	Known  bool      // la branche est connue d'endoflife.date
	Next   string    // branche maintenue la plus récente ("" : inconnue)
}

// Listening : le service tourne et écoute sur au moins une adresse TCP (publique ou non). Pour
// la pertinence : le code d'un service qui écoute est atteignable par le réseau, au moins local.
func (h HostService) Listening() bool {
	return h.State == services.StateRunning && len(h.Listen) > 0
}

// ListeningPackages : pour chaque cible, les paquets (noms OSV, sources) des services qui
// écoutent (Listening). Prévu pour relevance.Input.Listening : dans snapInputs,
// in.listening = ListeningPackages(in.services), puis dans assembly.target,
// Listening: in.listening[t.ID][k.Name] (à ajouter aussi à assessKey).
func ListeningPackages(svcs map[string][]HostService) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for id, hs := range svcs {
		for _, h := range hs {
			if !h.Listening() || h.Source == "" {
				continue
			}
			if out[id] == nil {
				out[id] = map[string]bool{}
			}
			out[id][h.Source] = true
		}
	}
	return out
}

// reach : ce que l'état du service dit de son atteignabilité, pour la pertinence
// (relevance.Input.Service) : arrêté, n'écoute qu'en local, ou "" (joignable, ou inconnu).
func (h HostService) reach() string {
	switch {
	case h.State == services.StateStopped:
		return relevance.ServiceStopped
	case h.State == services.StateRunning && services.LoopbackOnly(h.Listen):
		return relevance.ServiceLoopback
	}
	return ""
}

// sourceReach : reach, pour les failles de la source entière du service. Vide quand la source
// livre aussi un client ou une bibliothèque : ses failles peuvent se jouer ailleurs.
func (h HostService) sourceReach() string {
	if !h.serverOnly() {
		return ""
	}
	return h.reach()
}

// serverOnly : tous les paquets binaires installés de la source du service sont ceux du serveur.
// Sinon (libpq5, postgresql-client-15, ssh-agent, libmariadb3…), une faille de la source peut
// viser un client ou une bibliothèque qu'une application utilise : l'état du serveur n'en dit
// rien. Sans liste des paquets binaires (secondaire plus ancien), on ne sait pas : non plus.
func (h HostService) serverOnly() bool {
	prod, ok := services.Lookup(h.Name)
	if !ok || prod.Packages == nil || len(h.Binaries) == 0 {
		return false
	}
	for _, b := range h.Binaries {
		if !prod.Packages.MatchString(b) {
			return false
		}
	}
	return true
}

// reachRank : 0 pour le plus atteignable.
func reachRank(r string) int {
	switch r {
	case relevance.ServiceLoopback:
		return 1
	case relevance.ServiceStopped:
		return 2
	}
	return 0
}

// servicePkgReach : pour chaque cible, l'atteignabilité (reach) des paquets de ses services.
// Un paquet de deux services garde la plus atteignable des deux.
func servicePkgReach(svcs map[string][]HostService) map[string]map[string]string {
	out := map[string]map[string]string{}
	for id, hs := range svcs {
		for _, h := range hs {
			if h.Source == "" {
				continue
			}
			if out[id] == nil {
				out[id] = map[string]string{}
			}
			r := h.sourceReach()
			if prev, seen := out[id][h.Source]; !seen || reachRank(r) < reachRank(prev) {
				out[id][h.Source] = r
			}
		}
	}
	return out
}

// Behind : une version plus récente de la même branche est publiée.
func (h HostService) Behind() bool {
	return h.Known && h.Version != "" && h.Latest != "" && h.newer(h.Latest, h.Version)
}

// newer : la version a est plus récente que b. Pour k3s, la révision compte (1.27.15+k3s2 >
// 1.27.15+k3s1) et une version amont sans révision ne dépasse pas la même avec (1.33.1 ≯
// 1.33.1+k3s1), comme au NIST (intel.CompareVersions).
func (h HostService) newer(a, b string) bool {
	if h.Name != services.IDK3s {
		return newerVersion(a, b)
	}
	c, ok := intel.CompareVersions(a, b)
	return a != "" && (b == "" || (ok && c > 0))
}

// EndNote : « plus maintenue depuis nov. 2024 », ou « plus maintenue ».
func (h HostService) EndNote() string {
	return strings.Replace(endedSince(&h), "maintenu", "maintenue", 1)
}

// Ports : les ports en écoute, sans doublon (« 5432 » pour 0.0.0.0:5432 et [::]:5432).
func (h HostService) Ports() []string {
	var out []string
	for _, l := range h.Listen {
		if p := services.Port(l); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// ReplaceServices remplace les services d'une cible (hôte). L'exposition est recalculée ici
// d'après les adresses d'écoute, sans se fier à ce qu'envoie un secondaire.
//
// Rien n'est écrit quand les services n'ont pas changé (le cas de presque tous les tours) :
// services compte dans data_gen, les réécrire faisait recalculer tous les constats au dashboard.
func (s *Store) ReplaceServices(ctx context.Context, targetID string, svcs []report.Service) error {
	same, err := s.sameServices(ctx, targetID, svcs)
	if err != nil || same {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM services WHERE target_id = ? OR target_id NOT IN (SELECT id FROM targets)`, targetID); err != nil {
			return err
		}
		for _, v := range svcs {
			if !services.Valid(v) {
				continue // produit inconnu de cette version (secondaire plus récent), ou noms invalides
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO services(target_id, name, package, version, source, ecosystem, state, listen, public, vendor, binaries, exe, version_from, config, backup)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
				targetID, v.Name, v.Package, v.Version, v.Source, v.Ecosystem, v.State, strings.Join(v.Listen, ","), services.Public(v.Listen), v.Vendor,
				strings.Join(v.Binaries, " "), v.Exe, v.VersionFrom, configJSON(v), backupJSON(v))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// sameServices dit si la cible a déjà exactement ces services, et aucun service orphelin
// (cible oubliée) n'attend d'être retiré.
func (s *Store) sameServices(ctx context.Context, targetID string, svcs []report.Service) (bool, error) {
	if orphan, err := exists(ctx, s.db, `SELECT 1 FROM services WHERE target_id NOT IN (SELECT id FROM targets) LIMIT 1`); err != nil || orphan {
		return false, err
	}
	want := map[[3]string]string{} // clé primaire (sans la cible) → colonnes écrites ; le premier l'emporte, comme ON CONFLICT DO NOTHING
	for _, v := range svcs {
		k := [3]string{v.Name, v.Package, v.Version}
		if _, dup := want[k]; !dup && services.Valid(v) {
			want[k] = serviceSig(v.Source, v.Ecosystem, v.State, strings.Join(v.Listen, ","), services.Public(v.Listen), v.Vendor, strings.Join(v.Binaries, " "), v.Exe, v.VersionFrom, configJSON(v), backupJSON(v))
		}
	}
	n := 0
	same := true
	err := s.each(ctx, `SELECT name, package, version, source, ecosystem, state, listen, public, vendor, binaries, exe, version_from, config, backup FROM services WHERE target_id = ?`, func(rows *sql.Rows) error {
		var k [3]string
		var source, eco, state, listen, binaries, exe, versionFrom, config, backup string
		var public, vendor bool
		if err := rows.Scan(&k[0], &k[1], &k[2], &source, &eco, &state, &listen, &public, &vendor, &binaries, &exe, &versionFrom, &config, &backup); err != nil {
			return err
		}
		n++
		if sig, ok := want[k]; !ok || sig != serviceSig(source, eco, state, listen, public, vendor, binaries, exe, versionFrom, config, backup) {
			same = false
		}
		return nil
	}, targetID)
	return same && n == len(want), err
}

func serviceSig(source, eco, state, listen string, public, vendor bool, binaries, exe, versionFrom, config, backup string) string {
	return strings.Join([]string{source, eco, state, listen, strconv.FormatBool(public), strconv.FormatBool(vendor), binaries, exe, versionFrom, config, backup}, "\x1f")
}

// parseConfig : la configuration enregistrée d'un service (nil sans, ou illisible).
func parseConfig(s string) *report.ServiceConfig {
	if s == "" {
		return nil
	}
	c := &report.ServiceConfig{}
	if json.Unmarshal([]byte(s), c) != nil {
		return nil
	}
	return c
}

// configJSON : la configuration relevée d'un service, nettoyée, telle qu'enregistrée ("" sans).
func configJSON(v report.Service) string {
	c := services.CleanConfig(v.Name, v.Config)
	if c == nil {
		return ""
	}
	b, _ := json.Marshal(c) // types sans canal ni fonction : ne peut échouer
	return string(b)
}

// backupJSON : la sauvegarde relevée d'un service, nettoyée, telle qu'enregistrée ("" : non cherchée).
func backupJSON(v report.Service) string {
	b := services.CleanBackup(v.Name, v.Backup)
	if b == nil {
		return ""
	}
	out, _ := json.Marshal(b)
	return string(out)
}

// parseBackup : la sauvegarde enregistrée d'un service (nil : non cherchée, ou illisible).
func parseBackup(s string) *report.Backup {
	if s == "" {
		return nil
	}
	b := &report.Backup{}
	if json.Unmarshal([]byte(s), b) != nil {
		return nil
	}
	return b
}

// EOLCycle est une branche d'un produit et sa fin de support.
type EOLCycle struct {
	Cycle  string    // « 15 », « 7.0 »
	EOL    time.Time // fin de support (zéro : pas de date)
	Ended  bool      // plus maintenue (sans date connue)
	Latest string    // dernière version publiée de la branche
	// Extended : fin du support étendu (systèmes : ELTS de Debian, ESM d'Ubuntu ; zéro : aucun).
	Extended time.Time
}

// eolText : la fin de support telle qu'enregistrée (date, « true » sans date, vide).
func (c EOLCycle) eolText() string {
	switch {
	case !c.EOL.IsZero():
		return c.EOL.UTC().Format(time.DateOnly)
	case c.Ended:
		return "true"
	}
	return ""
}

// ReplaceEOL enregistre les branches des produits téléchargés et note la source à jour.
// Les produits absents de cycles gardent leurs données.
func (s *Store) ReplaceEOL(ctx context.Context, cycles map[string][]EOLCycle) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n := 0
		for product, cs := range cycles {
			if _, err := tx.ExecContext(ctx, `DELETE FROM eol_cycles WHERE product = ?`, product); err != nil {
				return err
			}
			for _, c := range cs {
				if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO eol_cycles(product, cycle, eol, latest, extended) VALUES (?, ?, ?, ?, ?)`,
					product, c.Cycle, c.eolText(), c.Latest, dateText(c.Extended)); err != nil {
					return err
				}
				n++
			}
		}
		return setFeed(ctx, tx, FeedEOL, n)
	})
}

// ClearEOL oublie les fins de support (source coupée par le réglage).
func (s *Store) ClearEOL(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM eol_cycles`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM feeds WHERE name = ?`, FeedEOL)
		return err
	})
}

// ServiceProducts : les produits endoflife.date des services présents sur les machines, et
// missing : l'un d'eux n'a encore aucune branche en base (produit nouvellement vu).
func (s *Store) ServiceProducts(ctx context.Context) (products []string, missing bool, err error) {
	have := map[string]bool{}
	if err := s.each(ctx, `SELECT DISTINCT product FROM eol_cycles`, func(r *sql.Rows) error {
		var p string
		if err := r.Scan(&p); err != nil {
			return err
		}
		have[p] = true
		return nil
	}); err != nil {
		return nil, false, err
	}
	err = s.each(ctx, `SELECT DISTINCT s.name FROM services s JOIN targets t ON t.id = s.target_id WHERE t.present = 1 ORDER BY 1`, func(r *sql.Rows) error {
		var n string
		if err := r.Scan(&n); err != nil {
			return err
		}
		if p, ok := services.Lookup(n); ok && p.EOL != "" && !slices.Contains(products, p.EOL) {
			products = append(products, p.EOL)
			missing = missing || !have[p.EOL]
		}
		return nil
	})
	return products, missing, err
}

// loadServices : les services des cibles présentes, avec la fin de support de leur branche.
func (s *Store) loadServices(ctx context.Context, now time.Time) (map[string][]HostService, error) {
	cycles := map[string][]EOLCycle{}
	if err := s.each(ctx, `SELECT product, cycle, eol, latest FROM eol_cycles`, func(r *sql.Rows) error {
		var p, eol string
		var c EOLCycle
		if err := r.Scan(&p, &c.Cycle, &eol, &c.Latest); err != nil {
			return err
		}
		if eol == "true" {
			c.Ended = true
		} else if t, err := time.Parse(time.DateOnly, eol); err == nil {
			c.EOL = t
		}
		cycles[p] = append(cycles[p], c)
		return nil
	}); err != nil {
		return nil, err
	}
	out := map[string][]HostService{}
	err := s.each(ctx, `SELECT s.target_id, s.name, s.package, s.version, s.source, s.ecosystem, s.state, s.listen, s.public, s.vendor, s.binaries, s.exe, s.version_from, s.config, s.backup, t.kind, t.deploy
FROM services s JOIN targets t ON t.id = s.target_id WHERE t.present = 1 ORDER BY s.target_id`, func(r *sql.Rows) error {
		var h HostService
		var listen, bins, config, backup, kind, deploy string
		if err := r.Scan(&h.TargetID, &h.Name, &h.Package, &h.Version, &h.Source, &h.Ecosystem, &h.State, &listen, &h.Public, &h.Vendor, &bins, &h.Exe, &h.VersionFrom, &config, &backup, &kind, &deploy); err != nil {
			return err
		}
		h.Config, h.Backup = parseConfig(config), parseBackup(backup)
		h.Cluster = k3sCluster(h.Name, kind, deploy)
		h.Listen, h.Binaries = splitNonEmpty(listen, ","), strings.Fields(bins)
		p, _ := services.Lookup(h.Name)
		h.Label, h.Category = p.Label, p.Category
		h.Branch = p.Branch(h.Version)
		if p.EOL != "" {
			applyEOL(&h, cycles[p.EOL], now)
		}
		out[h.TargetID] = append(out[h.TargetID], h)
		return nil
	})
	for _, hs := range out {
		slices.SortStableFunc(hs, func(a, b HostService) int {
			return cmp.Or(cmp.Compare(services.Rank(a.Name), services.Rank(b.Name)), cmp.Compare(a.Package, b.Package))
		})
	}
	return out, err
}

// applyEOL : la branche du service, sa fin de support, et la branche vers laquelle migrer.
func applyEOL(h *HostService, cs []EOLCycle, now time.Time) {
	if c, ok := cycleOf(cs, h.Version); ok {
		h.Branch, h.Latest, h.EOL, h.Known = c.Cycle, c.Latest, c.EOL, true
		h.Ended = c.Ended || (!c.EOL.IsZero() && !now.Before(c.EOL))
	}
	h.Next = nextBranch(cs, now)
}

// nextBranch : la branche maintenue la plus récente d'un produit, celle vers laquelle migrer.
func nextBranch(cs []EOLCycle, now time.Time) string {
	best := ""
	for _, c := range cs {
		maintained := !c.Ended && (c.EOL.IsZero() || now.Before(c.EOL))
		if maintained && (best == "" || newerVersion(c.Cycle, best)) {
			best = c.Cycle
		}
	}
	return best
}

// k3sCluster : le cluster d'un k3s, celui dont sa machine est un nœud ("" pour tout autre service).
func k3sCluster(name, kind, deploy string) string {
	if name != services.IDK3s || deploy == "" {
		return ""
	}
	return NodeCluster(kind, parseDeploy(deploy))
}

// cycleOf : la branche d'une version, la plus précise de celles qui la préfixent (« 10.11 »
// pour MariaDB 10.11.6, « 15 » pour PostgreSQL 15.4).
func cycleOf(cs []EOLCycle, version string) (EOLCycle, bool) {
	var best EOLCycle
	found := false
	for _, c := range cs {
		if (version == c.Cycle || strings.HasPrefix(version, c.Cycle+".")) && len(c.Cycle) > len(best.Cycle) {
			best, found = c, true
		}
	}
	return best, found
}

// HostServices : les services d'une machine (cible hôte présente), dans l'ordre du catalogue.
func (s *Store) HostServices(ctx context.Context, targetID string) ([]HostService, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return nil, err
	}
	return sn.services[targetID], nil
}

// exposedSure : le service écoute en public, et rien ne dit que la machine est hors d'atteinte
// (pas « à vérifier ») : ses failles comptent comme exposées.
func (h HostService) exposedSure() bool { return h.Public && !h.Unsure && !h.dismissed }

// exposedPkgs : pour chaque cible, les paquets (noms OSV) des services qui écoutent en public,
// exposition non prouvée exceptée. Leurs failles sont « exposées » même si la cible ne publie
// aucun port.
func exposedPkgs(svcs map[string][]HostService) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for id, hs := range svcs {
		for _, h := range hs {
			if !h.exposedSure() || h.Source == "" {
				continue
			}
			if out[id] == nil {
				out[id] = map[string]bool{}
			}
			out[id][h.Source] = true
		}
	}
	return out
}

// serviceOf : le service de la machine dont ce constat touche le paquet (nil : aucun). Le
// constat porte sur le paquet source (postgresql-15) ; le geste met à jour tous ses binaires
// installés (postgresql-15, postgresql-client-15, libpq5), donc corrige bien la faille.
// FindingPackage.Binaries n'est pas nécessaire ici : HostService.Binaries suffit.
func serviceOf(svcs map[string][]HostService, f *Finding) *HostService {
	if f.Kind != KindHost {
		return nil
	}
	hs := svcs[f.TargetID]
	if f.Ecosystem == EcoNVD {
		k := PkgKey{f.Ecosystem, f.Package, f.Version}
		for i := range hs {
			if hs[i].ByCPE() && cpeKey(&hs[i]) == k {
				return &hs[i]
			}
		}
		return nil
	}
	for i := range hs {
		// Sans la liste des binaires de la source (secondaire plus ancien), la commande du geste
		// ne corrigerait pas forcément la faille : elle reste au geste de l'hôte.
		if hs[i].Source != "" && hs[i].Source == f.Package && hs[i].Ecosystem == f.Ecosystem && len(hs[i].Binaries) > 0 &&
			(hs[i].Version == "" || hs[i].Version == services.Upstream(f.Version)) {
			return &hs[i]
		}
	}
	return nil
}

// publicTarget : la cible vue par les paquets d'un service qui écoute en public, exposée
// (nil quand aucun service n'écoute en public, ou que la cible l'est déjà).
func publicTarget(ft *FindingTarget, pkgs map[string]bool) *FindingTarget {
	if len(pkgs) == 0 || ft.Exposed {
		return nil
	}
	c := *ft
	c.Exposed = true
	return &c
}

// pkgTarget : la cible du constat d'un paquet, exposée quand le paquet est celui d'un service
// qui écoute en public.
func pkgTarget(ft, public *FindingTarget, exposed map[string]bool, pkg string) *FindingTarget {
	if public != nil && exposed[pkg] {
		return public
	}
	return ft
}

// actionKeyOf : le geste d'un constat, et son service quand c'est un geste de service (les
// paquets d'un service quittent le geste de l'hôte).
func actionKeyOf(sn *snapshot, f *Finding) (string, *HostService) {
	if k, ok := bundledKey(sn, f); ok {
		return k, nil // composant de k3s ou RKE2 : sous le geste de la distribution
	}
	ak := actionKey(f)
	if h := serviceOf(sn.services, f); h != nil && (strings.HasPrefix(ak, ActHost+"|") || f.Ecosystem == EcoNVD) {
		return serviceKey(h), h
	}
	return ak, nil
}

// attach rattache au geste le service du constat f (nil : un nœud qui s'y joint sans faille), ou
// le composant de k3s ou RKE2 qu'est la cible de f.
func (x *actAcc) attach(h *HostService, f *Finding) {
	if f != nil && h == nil && x.a.Kind == ActService {
		if distro, comp, _ := componentOf(f); distro != "" { // le geste de la distribution : bundledKey l'a déjà dit
			x.addBundled(f, distro, comp)
		}
	}
	if h == nil {
		return
	}
	if f != nil && h.clusterWide() {
		x.addOwnFix(f.Fixed)
	}
	// Le k3s d'un cluster : le nœud le plus en retard donne la version de départ du geste.
	if x.svc == nil || (h.clusterWide() && x.svc.clusterWide() && h.Version != "" &&
		(x.svc.Version == "" || h.newer(x.svc.Version, h.Version))) {
		x.svc = h
	}
}
