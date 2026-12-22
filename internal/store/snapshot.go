package store

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
)

// Instantané des constats.
//
// Toutes les vues (dashboard, API, MCP, alertes) lisent la même chose : la liste
// complète des constats des cibles présentes, avec leur priorité et leur pertinence.
// Elle est calculée en une passe — quelques requêtes simples sans sous-requête corrélée,
// puis les jointures en Go avec des tables de hachage — et les filtres s'appliquent
// ensuite en mémoire. Le dashboard garde l'instantané tant que les données ne changent
// pas : chaque page coûte alors quelques microsecondes de filtre au lieu de secondes de SQL.
//
// « Les données changent » se lit dans data_gen, un compteur que des triggers SQLite
// incrémentent à chaque écriture d'une table dont dépend l'instantané. Le compteur vit
// dans la base : il voit les écritures du collecteur (autre processus) comme celles du
// dashboard, sans que personne n'ait à penser à l'incrémenter.

// genTables sont les tables lues par l'instantané. packages n'y est pas : il n'est écrit
// que par ReplacePackages, qui fait avancer data_gen lui-même dans la même transaction (et
// PruneSources ne supprime que des paquets orphelins, invisibles des cibles).
var genTables = []string{"targets", "sources", "package_vulns", "vulns", "vuln_cves", "kev", "epss", "triage", "action_decisions", "exposure_decisions", "target_settings", "feeds", "nvd", "announcements", "bumps", "latest_versions", "repo_prs", "repo_pr_changes", "services", "eol_cycles", "distro_status", "fleet_rules", "cpe_ranges", "host_listen", "host_updates", "kube_coverage", "scan_sources"}

func genSchema() string {
	return `CREATE TABLE IF NOT EXISTS data_gen (id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL);
`
}

// genVolatile : colonnes que l'instantané lit sans qu'un changement doive le faire recalculer.
// Elles bougent à chaque tour sans rien changer aux constats (dernière présence d'une cible,
// date d'inventaire d'une source) ; le cache du dashboard se recalcule de toute façon au plus
// tard après quelques minutes (EnableReadCache).
var genVolatile = map[string]bool{"targets.last_seen": true, "sources.scanned_at": true}

// genTriggers met les déclencheurs de data_gen à jour. Celui des UPDATE ne compte que les
// lignes qui changent vraiment : une réécriture à l'identique (upsert d'un tour où rien n'a
// bougé) ne fait pas recalculer tous les constats au dashboard. Les colonnes sont lues dans la
// base, une colonne ajoutée par une migration est donc suivie d'office. Rien n'est écrit
// quand les déclencheurs sont déjà à jour (ouvrir la base ne doit pas prendre le verrou).
func genTriggers(ctx context.Context, db *sql.DB) error {
	want, err := wantedGenTriggers(ctx, db)
	if err != nil {
		return err
	}
	have, err := genTriggersInBase(ctx, db)
	if err != nil {
		return err
	}
	var ddl []string
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if have[name] != want[name] {
			ddl = append(ddl, "DROP TRIGGER IF EXISTS "+name, want[name])
		}
	}
	if len(ddl) == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range ddl {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// wantedGenTriggers : les déclencheurs attendus, par nom.
func wantedGenTriggers(ctx context.Context, db *sql.DB) (map[string]string, error) {
	want := map[string]string{}
	for _, t := range genTables {
		cols, err := tableColumns(ctx, db, t)
		if err != nil {
			return nil, err
		}
		var changed []string
		for _, c := range cols {
			if !genVolatile[t+"."+c] {
				changed = append(changed, fmt.Sprintf(`NEW.%q IS NOT OLD.%q`, c, c))
			}
		}
		for _, op := range []string{"INSERT", "UPDATE", "DELETE"} {
			when := ""
			if op == "UPDATE" {
				when = " WHEN " + strings.Join(changed, " OR ")
			}
			name := "gen_" + t + "_" + strings.ToLower(op)
			want[name] = fmt.Sprintf("CREATE TRIGGER %s AFTER %s ON %s%s BEGIN UPDATE data_gen SET n = n + 1 WHERE id = 1; END", name, op, t, when)
		}
	}
	return want, nil
}

// genTriggersInBase : les déclencheurs de data_gen présents dans la base, par nom.
func genTriggersInBase(ctx context.Context, db *sql.DB) (map[string]string, error) {
	have := map[string]string{}
	rows, err := db.QueryContext(ctx, `SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'gen\_%' ESCAPE '\'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, q string
		if err := rows.Scan(&name, &q); err != nil {
			return nil, err
		}
		have[name] = q
	}
	return have, rows.Err()
}

// tableColumns renvoie les colonnes d'une table, dans l'ordre.
func tableColumns(ctx context.Context, db *sql.DB, table string) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DataGeneration renvoie le compteur de modifications des données des constats.
func (s *Store) DataGeneration(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT n FROM data_gen WHERE id = 1`).Scan(&n)
	return n, err
}

// snapshot est l'état calculé de tous les constats à une génération donnée.
type snapshot struct {
	scope     Scope // dossier et étiquette d'un instantané dérivé (inFolder) ; vide : la flotte
	gen       int64
	startedAt time.Time // début du calcul : les écritures d'avant y sont
	builtAt   time.Time

	findings []Finding // cibles présentes, écartés compris, dans l'ordre d'affichage
	targets  []TargetSummary
	byTarget map[string][]int // cible → index dans findings
	byVuln   map[string][]int // faille → index dans findings
	feeds    map[string]Feed
	services map[string][]HostService // cible (hôte) → services installés
	// hostListen : relevé d'écoute de chaque hôte, et ses interfaces d'administration ouvertes.
	hostListen map[string]hostListen
	folded     map[foldKey]bool // avis groupés repliés sur leurs CVE (advisories.go)
	sources    []ScanSource     // relevé par source de chaque machine (scan_sources.go)

	overviewOnce sync.Once
	overview     Overview
	openOnce     sync.Once
	open         map[string][]exposure // cible → bases joignables d'Internet (services_exposure.go)
	presentOnce  sync.Once
	present      map[[2]string]bool // couples (cible, faille) présents
	risksOnce    sync.Once
	risks        []ProjectRisk
	actionsOnce  sync.Once
	actions      ActionPlan
	actionsErr   error
	distrosOnce  sync.Once
	distros      map[string]bool // distributions prouvées par cluster (bundled_actions.go)
	// osTargets : les cibles dont le système est en fin de support, failles connues ou non
	// (os_eol_actions.go).
	osTargets []osTarget

	folders folderSubs // instantanés dérivés par dossier (voir inFolder)
}

// ---- Construction ----

type pkgAgg struct {
	locs     []string
	dev      bool // tous les exemplaires sont « dev »
	layerCmd string
	reach    bool
	linked   []string
	dep      string // direct l'emporte sur indirect, qui l'emporte sur system
	via      []string
	path     string // le plus court chemin de dépendances connu (lockfile)
	// bins : paquets binaires installés pour ce paquet source (lus dans les PURL des
	// paquets système) ; binsUnknown : une installation n'avait pas de PURL lisible.
	bins        []string
	binsUnknown bool
	view        *FindingPackage // partie commune des constats de ce paquet, faite au premier
	osEnd       *OSEnd          // son système n'est plus suivi par la sécurité (os_eol.go)
}

// findingPackage : la partie commune des constats du paquet k (une fois par paquet et source).
func (a *pkgAgg) findingPackage(k PkgKey) *FindingPackage {
	if a.view == nil {
		a.view = &FindingPackage{Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version, Locations: a.locs, Dep: a.dep, Via: a.via, Path: a.path, Binaries: a.binaries(), OSEnd: a.osEnd}
	}
	return a.view
}

func depRank(d string) int {
	switch d {
	case "direct":
		return 3
	case "indirect":
		return 2
	case "system":
		return 1
	}
	return 0
}

type pvRow struct {
	vuln, fixed string
	firstSeen   time.Time
}

type vulnRow struct {
	id, summary, severity, details string
	hasDetails                     bool // details lus (sinon vides : aucune règle ne les lit)
	published                      time.Time
	cves                           []string
	score                          float64
	nvdScore                       float64 // score du NIST, faute de score dans l'avis
	nvdSeverity                    string
	features                       relevance.Features
	kev, ransomware                bool
	epss                           float64
	epssKnown                      bool
	otherPlatform, disputed        *bool
	impact                         string
	refs                           []string     // avis groupés qui citent la faille (advisories.go)
	hits                           []exploitHit // avis groupé : exploitation de chacune de ses CVE
	inherited                      string       // CVE dont l'exploitation ne vaut pas pour cet avis (alias.go)
	view                           *FindingVuln // partie commune des constats de la faille, faite au premier
}

// findingVuln : la partie commune des constats de la faille (une fois par faille).
func (v *vulnRow) findingVuln() *FindingVuln {
	if v.view == nil {
		v.view = &FindingVuln{
			VulnID: v.id, CVEs: v.cves, Summary: v.summary, Severity: v.severity, Score: v.score,
			KEV: v.kev, Ransomware: v.ransomware, EPSS: v.epss, EPSSKnown: v.epssKnown, Published: v.published, Impact: v.impact, Inherited: v.inherited, Refs: v.refs,
		}
	}
	return v.view
}

type targetSetting struct{ criticality, origin, role, outage, folder, labels string }

type triageRow struct {
	status, note string
	until        time.Time
}

func (s *Store) buildSnapshot(ctx context.Context) (*snapshot, error) {
	s.builds.Add(1)
	start := time.Now()
	gen, err := s.DataGeneration(ctx)
	if err != nil {
		gen = -1 // base pas encore migrée : l'instantané ne sera pas gardé
	}
	sn := &snapshot{gen: gen, startedAt: start}
	in, err := s.snapInputs(ctx)
	if err != nil {
		return nil, err
	}
	if sn.feeds, err = s.Feeds(ctx); err != nil {
		return nil, err
	}
	if sn.sources, err = s.ScanSources(ctx, WholeFleet); err != nil {
		return nil, err
	}
	sn.findings = in.assemble(time.Now())
	sn.services, sn.osTargets, sn.hostListen = in.services, in.osTargets, in.hostListen
	sn.folded = in.folded
	sortFindings(sn.findings)
	sn.byTarget = map[string][]int{}
	sn.byVuln = map[string][]int{}
	for i, f := range sn.findings {
		sn.byTarget[f.TargetID] = append(sn.byTarget[f.TargetID], i)
		sn.byVuln[f.VulnID] = append(sn.byVuln[f.VulnID], i)
	}
	sn.targets = make([]TargetSummary, len(in.targets))
	for i, t := range in.targets {
		sn.targets[i] = t.TargetSummary
	}
	sn.builtAt = time.Now()
	snapshotBuilt(time.Since(start), len(sn.findings))
	return sn, nil
}

// snapInputs : ce que la base sait, lu une fois par instantané.
type snapInputs struct {
	targets   []targetRow                     // cibles présentes, dans l'ordre d'affichage
	settings  map[string]targetSetting        // réglages par cible
	fleet     fleet                           // règles de dossiers et d'étiquettes
	triage    map[string]map[string]triageRow // cible → faille → suivi
	pvs       map[PkgKey][]pvRow              // failles connues par paquet
	bySource  map[string]map[PkgKey]*pkgAgg   // paquets vulnérables de chaque source
	vulns     map[string]*vulnRow             // fiches des failles rencontrées, avec KEV, EPSS et NVD
	services  map[string][]HostService        // services de l'hôte (voir services.go)
	exposed   map[string]map[string]bool      // cible → paquets des services qui écoutent en public
	listening map[string]map[string]bool      // cible → paquets des services qui écoutent (toute adresse)
	known     map[string]bool                 // cible → écoute entièrement relevée (host_listen)
	distro    map[distroKey]distroNote        // décisions des distributions sur les failles non corrigées
	cpe       map[string][]cpeHit             // cible → services rapprochés par CPE et touchés (services_cpe.go)
	reach     map[string]map[string]string    // cible → paquets des services arrêtés ou qui n'écoutent qu'en local
	osEnds    map[string][]sourceEnd          // source → systèmes en fin de support qu'elle contient (os_eol.go)
	osTargets []osTarget                      // cibles de ces sources, faites par assemble
	// notExposed : les décisions « pas exposée », par cible (exposure_decision.go).
	notExposed map[string]exposureRow
	// hostListen : le relevé d'écoute de chaque hôte, avec ses interfaces d'administration
	// ouvertes (admin.go).
	hostListen map[string]hostListen
	folded     map[foldKey]bool // avis groupés repliés sur leurs CVE (advisories.go)
}

func (s *Store) snapInputs(ctx context.Context) (*snapInputs, error) {
	in := &snapInputs{}
	var err error
	if in.targets, err = s.loadTargets(ctx, "t.present = 1"); err != nil {
		return nil, err
	}
	qualifyProjects(in.targets)
	if in.settings, err = s.loadTargetSettings(ctx); err != nil {
		return nil, err
	}
	if in.fleet, err = s.loadFleet(ctx); err != nil {
		return nil, err
	}
	if in.triage, err = s.loadTriage(ctx); err != nil {
		return nil, err
	}
	if in.pvs, err = s.loadPkgVulns(ctx); err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, t := range in.targets {
		used[t.Source] = true
	}
	if err := s.loadPkgInputs(ctx, in, used); err != nil {
		return nil, err
	}
	if in.vulns, err = s.loadVulnRows(ctx); err != nil {
		return nil, err
	}
	if err := s.addDetails(ctx, in); err != nil {
		return nil, err
	}
	in.foldAdvisories()
	if err := s.loadExposure(ctx, in); err != nil {
		return nil, err
	}
	in.exposed = exposedPkgs(in.services)
	in.listening = ListeningPackages(in.services)
	in.known = addListening(in.listening, in.hostListen)
	if in.distro, err = s.loadDistroStatus(ctx); err != nil {
		return nil, err
	}
	in.reach = servicePkgReach(in.services)
	ranges, err := s.loadCPERanges(ctx)
	if err != nil {
		return nil, err
	}
	in.addCPE(ranges)
	return in, nil
}

func (s *Store) loadTargetSettings(ctx context.Context) (map[string]targetSetting, error) {
	settings := map[string]targetSetting{}
	err := s.each(ctx, `SELECT target_id, criticality, origin, role, outage, folder, labels FROM target_settings`, func(r *sql.Rows) error {
		var id string
		var ts targetSetting
		if err := r.Scan(&id, &ts.criticality, &ts.origin, &ts.role, &ts.outage, &ts.folder, &ts.labels); err != nil {
			return err
		}
		settings[id] = ts
		return nil
	})
	return settings, err
}

func (s *Store) loadTriage(ctx context.Context) (map[string]map[string]triageRow, error) {
	triage := map[string]map[string]triageRow{}
	err := s.each(ctx, `SELECT target_id, vuln_id, status, note, until FROM triage`, func(r *sql.Rows) error {
		var t, v, until string
		var tr triageRow
		if err := r.Scan(&t, &v, &tr.status, &tr.note, &until); err != nil {
			return err
		}
		tr.until = ParseTime(until)
		if triage[t] == nil {
			triage[t] = map[string]triageRow{}
		}
		triage[t][v] = tr
		return nil
	})
	return triage, err
}

func (s *Store) loadPkgVulns(ctx context.Context) (map[PkgKey][]pvRow, error) {
	pvs := map[PkgKey][]pvRow{}
	err := s.each(ctx, `SELECT ecosystem, name, version, vuln_id, fixed, first_seen FROM package_vulns`, func(r *sql.Rows) error {
		var k PkgKey
		var p pvRow
		var first string
		if err := r.Scan(&k.Ecosystem, &k.Name, &k.Version, &p.vuln, &p.fixed, &first); err != nil {
			return err
		}
		p.firstSeen = ParseTime(first)
		pvs[k] = append(pvs[k], p)
		return nil
	})
	return pvs, err
}

// loadVulnerablePkgs : les paquets vulnérables des sources utilisées, parcourus depuis les
// clés de package_vulns (index packages_key), pas depuis les dizaines de milliers de
// paquets sains.
func (s *Store) loadVulnerablePkgs(ctx context.Context, used map[string]bool) (map[string]map[PkgKey]*pkgAgg, error) {
	bySource := map[string]map[PkgKey]*pkgAgg{}
	err := s.each(ctx, `SELECT p.source, p.ecosystem, p.name, p.version, p.purl, p.location, p.dev, p.layer_cmd, p.reach, p.linked, p.dep, p.via, p.path
FROM (SELECT DISTINCT ecosystem, name, version FROM package_vulns) k
CROSS JOIN packages p ON p.ecosystem = k.ecosystem AND p.name = k.name AND p.version = k.version`, func(r *sql.Rows) error {
		var row pkgRow
		if err := r.Scan(&row.src, &row.k.Ecosystem, &row.k.Name, &row.k.Version, &row.purl, &row.loc, &row.dev, &row.layer, &row.reach, &row.linked, &row.dep, &row.via, &row.path); err != nil {
			return err
		}
		if !used[row.src] {
			return nil
		}
		m := bySource[row.src]
		if m == nil {
			m = map[PkgKey]*pkgAgg{}
			bySource[row.src] = m
		}
		a := m[row.k]
		if a == nil {
			a = &pkgAgg{dev: row.dev, reach: row.reach, layerCmd: row.layer}
			m[row.k] = a
		}
		a.merge(row)
		return nil
	})
	return bySource, err
}

// pkgRow est une installation d'un paquet dans une source.
type pkgRow struct {
	src, purl, loc, layer, linked, dep, via, path string
	k                                             PkgKey
	dev, reach                                    bool
}

// merge cumule une installation de plus du même paquet dans la source. Mêmes règles que
// l'ancien GROUP BY : MIN(dev), MAX(layer_cmd), MIN(reach).
func (a *pkgAgg) merge(r pkgRow) {
	a.dev = a.dev && r.dev
	a.reach = a.reach && r.reach
	a.layerCmd = max(a.layerCmd, r.layer)
	if depRank(r.dep) > depRank(a.dep) {
		a.dep = r.dep
	}
	for _, v := range strings.Split(r.via, "\n") {
		if v != "" && !slices.Contains(a.via, v) {
			a.via = append(a.via, v)
		}
	}
	if r.path != "" && (a.path == "" || len(r.path) < len(a.path)) {
		a.path = r.path
	}
	a.addBinary(r)
	if r.loc != "" && !slices.Contains(a.locs, r.loc) {
		a.locs = append(a.locs, r.loc)
	}
	for _, l := range strings.Split(r.linked, "\n") {
		if l != "" {
			a.linked = append(a.linked, l)
		}
	}
}

// addBinary note le paquet binaire d'une installation d'un paquet système (le nom de sa
// PURL : qemu-utils pour le paquet source qemu).
func (a *pkgAgg) addBinary(r pkgRow) {
	if a.binsUnknown || !relevance.IsOS(r.k.Ecosystem) {
		return
	}
	name := purlName(r.purl)
	if name == "" {
		a.binsUnknown, a.bins = true, nil
		return
	}
	if i, found := slices.BinarySearch(a.bins, name); !found {
		a.bins = slices.Insert(a.bins, i, name)
	}
}

// binaries : les paquets binaires installés, nil si on ne les connaît pas tous.
func (a *pkgAgg) binaries() []string {
	if a.binsUnknown {
		return nil
	}
	return a.bins
}

// purlName : le nom d'une PURL (pkg:deb/debian/qemu-utils@1:10.0.2?arch=amd64 → qemu-utils).
func purlName(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "@?#"); i >= 0 {
		rest = rest[:i]
	}
	i := strings.LastIndexByte(rest, '/')
	if i < 0 {
		return ""
	}
	name := rest[i+1:]
	if strings.ContainsRune(name, '%') {
		if u, err := url.PathUnescape(name); err == nil {
			name = u
		}
	}
	return name
}

// loadVulnRows lit les fiches des failles rencontrées, puis leur ajoute KEV, EPSS et, pour
// celles qui n'ont pas de score, celui du NIST.
func (s *Store) loadVulnRows(ctx context.Context) (map[string]*vulnRow, error) {
	vulns, err := s.vulnSheets(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.addExploitation(ctx, vulns); err != nil {
		return nil, err
	}
	if err := s.addNVDScores(ctx, vulns); err != nil {
		return nil, err
	}
	if err := s.addNVDDescriptions(ctx, vulns); err != nil {
		return nil, err
	}
	return vulns, nil
}

// addNVDDescriptions : pour les fiches sans résumé ni détails, la description du NIST.
func (s *Store) addNVDDescriptions(ctx context.Context, vulns map[string]*vulnRow) error {
	missing := false
	for _, v := range vulns {
		if v.summary == "" {
			missing = true
			break
		}
	}
	if !missing {
		return nil
	}
	return s.each(ctx, `SELECT vc.vuln_id, n.description FROM vuln_cves vc JOIN nvd n ON n.cve = vc.cve WHERE n.description <> ''`, func(r *sql.Rows) error {
		var id, desc string
		if err := r.Scan(&id, &desc); err != nil {
			return err
		}
		if v := vulns[id]; v != nil && v.summary == "" {
			v.summary = osv.ShortSummary("", desc)
		}
		return nil
	})
}

// vulnSheets : les fiches des failles rencontrées.
func (s *Store) vulnSheets(ctx context.Context) (map[string]*vulnRow, error) {
	vulns := map[string]*vulnRow{}
	// Les détails (plusieurs Ko par fiche, la moitié de ce qu'allouait le calcul) ne sont lus
	// ici que s'ils servent à toutes les fiches : faute de résumé, ou de classement à jour.
	// Le reste vient de l'index vulns_sheet : la ligne n'est lue que pour ces détails-là.
	// Les quelques paquets dont les règles lisent le texte les reçoivent ensuite (addDetails).
	prefix := textVersion + "|"
	err := s.each(ctx, `SELECT id, summary, severity, score, cves, published, av, imports, minor, derived,
	CASE WHEN trim(summary) = '' OR substr(derived, 1, ?) <> ? THEN substr(details, 1, ?) END
FROM vulns`+s.sheets+` WHERE id IN (SELECT vuln_id FROM package_vulns UNION SELECT cve FROM cpe_ranges)`, func(r *sql.Rows) error {
		v := &vulnRow{}
		var cves, av, imports, minor, published, text string
		var details sql.NullString
		if err := r.Scan(&v.id, &v.summary, &v.severity, &v.score, &cves, &published, &av, &imports, &minor, &text, &details); err != nil {
			return err
		}
		v.details, v.hasDetails = details.String, details.Valid
		v.published = ParseTime(published)
		v.cves = splitNonEmpty(cves, ",")
		v.features = decodeFeatures(av, imports, minor)
		v.summary = osv.ShortSummary(v.summary, v.details)
		if t, ok := decodeText(text); ok {
			v.otherPlatform, v.disputed, v.impact = boolRef(t.otherPlatform), boolRef(t.disputed), t.impact
		} else { // fiche pas encore reclassée par le collecteur (RefreshVulnTexts)
			v.otherPlatform = derived.otherPlatform(v.id, v.summary, v.details)
			v.disputed = derived.disputed(v.id, v.summary, v.details)
			v.impact = derived.tag(v.id, v.summary, v.details).Code
		}
		vulns[v.id] = v
		return nil
	}, len(prefix), prefix, textMax)
	return vulns, err
}

// addDetails lit les détails des fiches qui touchent un paquet dont les règles de pertinence
// lisent le texte (relevance.NeedsDetails) : curl, openssl, qemu… quelques centaines au plus.
func (s *Store) addDetails(ctx context.Context, in *snapInputs) error {
	var ids []any
	for k, rows := range in.pvs {
		if !relevance.NeedsDetails(k.Ecosystem, k.Name) {
			continue
		}
		for _, pv := range rows {
			if v := in.vulns[pv.vuln]; v != nil && !v.hasDetails {
				v.hasDetails = true // une seule fois par fiche
				ids = append(ids, v.id)
			}
		}
	}
	for chunk := range slices.Chunk(ids, 500) {
		q := `SELECT id, substr(details, 1, ?) FROM vulns WHERE id IN (?` + strings.Repeat(",?", len(chunk)-1) + `)`
		err := s.each(ctx, q, func(r *sql.Rows) error {
			var id, details string
			if err := r.Scan(&id, &details); err != nil {
				return err
			}
			in.vulns[id].details = details
			return nil
		}, append([]any{textMax}, chunk...)...)
		if err != nil {
			return err
		}
	}
	return nil
}

// addExploitation : catalogue KEV et EPSS des CVE de chaque faille.
func (s *Store) addExploitation(ctx context.Context, vulns map[string]*vulnRow) error {
	pending := map[string]*aliasInfo{}
	err := s.each(ctx, `SELECT vc.vuln_id, vc.cve, k.ransomware, e.score, COALESCE(k.vendor, ''), COALESCE(k.product, ''), COALESCE(k.name, '') FROM vuln_cves vc
LEFT JOIN kev k ON k.cve = vc.cve LEFT JOIN epss e ON e.cve = vc.cve
WHERE k.cve IS NOT NULL OR e.cve IS NOT NULL`, func(r *sql.Rows) error {
		var id string
		var h exploitHit
		if err := r.Scan(&id, &h.cve, &h.ransom, &h.epss, &h.vendor, &h.product, &h.name); err != nil {
			return err
		}
		v := vulns[id]
		switch {
		case v == nil:
		case v.aliasOnly() && (h.ransom.Valid || h.epss.Float64 >= aliasEPSS):
			if pending[id] == nil {
				pending[id] = &aliasInfo{}
			}
			pending[id].hits = append(pending[id].hits, h)
		default:
			v.exploitation(h.ransom, h.epss)
			if groupedAdvisory(id) {
				v.hits = append(v.hits, h)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.settleAliases(ctx, vulns, pending)
}

// addNVDScores : score du NIST pour les avis OSV qui n'en portent pas encore.
func (s *Store) addNVDScores(ctx context.Context, vulns map[string]*vulnRow) error {
	if err := s.each(ctx, `SELECT vc.vuln_id, vc.cve, n.severity, n.score FROM vuln_cves vc JOIN nvd n ON n.cve = vc.cve WHERE n.score > 0`, func(r *sql.Rows) error {
		var id, cve, sev string
		var score float64
		if err := r.Scan(&id, &cve, &sev, &score); err != nil {
			return err
		}
		if v := vulns[id]; v != nil && v.score == 0 && v.inherited != cve && score > v.nvdScore {
			v.nvdScore = score
			v.nvdSeverity = cmp.Or(sev, v.nvdSeverity)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, v := range vulns {
		if v.score == 0 && v.nvdScore > 0 {
			v.score = v.nvdScore
			v.severity = cmp.Or(v.nvdSeverity, v.severity)
		}
	}
	return nil
}

// exploitation ajoute à la faille une CVE du catalogue KEV (ransom valide) ou notée par EPSS.
func (v *vulnRow) exploitation(ransom sql.NullInt64, epss sql.NullFloat64) {
	if ransom.Valid {
		v.kev = true
		v.ransomware = v.ransomware || ransom.Int64 > 0
	}
	if epss.Valid {
		v.epssKnown = true
		v.epss = max(v.epss, epss.Float64)
	}
}

// assemble croise cible × paquet vulnérable × faille.
func (in *snapInputs) assemble(now time.Time) []Finding {
	total := 0
	for _, t := range in.targets {
		for k := range in.bySource[t.Source] {
			total += len(in.pvs[k])
		}
	}
	as := assembly{in: in, now: now, all: make([]Finding, 0, total), assessed: map[assessKey]relevance.Result{}, builtBy: in.builtHere()}
	for i := range in.targets {
		as.target(&in.targets[i])
	}
	return as.all
}

// assessKey : le verdict de pertinence ne dépend que du paquet dans sa source, de la faille
// et de quelques traits de la cible : les répliques d'une même image le partagent.
type assessKey struct {
	pkgTraits

	pkg                    *pkgAgg
	vuln                   *vulnRow
	third, exposed, unsure bool
}

type assembly struct {
	in       *snapInputs
	now      time.Time
	all      []Finding
	assessed map[assessKey]relevance.Result
	builtBy  map[string]string // image construite sur place → dépôt de la cible qui la construit
}

// builtHere : les images sans registre que construit sur place une cible issue d'un dépôt git
// (application Coolify), par machine et référence. Un service voisin qui utilise la même image
// (« postiz-custom:local ») n'a pas de dépôt à lui, mais son image vient de celui-là. Une cible que
// l'utilisateur a réglée sur « utilisé tel quel » ne transmet rien.
func (in *snapInputs) builtHere() map[string]string {
	var out map[string]string
	for i := range in.targets {
		t := &in.targets[i]
		if t.CoolifyGit == "" || !localImage(t.Kind, t.Image, t.ImageDigest) || in.settings[t.ID].origin == OriginUsed {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[t.Node+"|"+strings.ToLower(t.Image)] = t.CoolifyGit
	}
	return out
}

// localImage : l'image d'un conteneur ne vient d'aucun registre : pas d'hôte dans son nom, pas de
// condensat de registre (RepoDigest).
func localImage(kind, image, digest string) bool {
	if kind != KindContainer || image == "" || digest != "" || strings.Contains(image, "@") {
		return false
	}
	host, _, ok := strings.Cut(image, "/")
	return !ok || (!strings.ContainsAny(host, ".:") && host != "localhost")
}

// target ajoute les constats d'une cible.
func (as *assembly) target(t *targetRow) {
	set := as.in.settings[t.ID]
	built := ""
	if t.CoolifyGit == "" && localImage(t.Kind, t.Image, t.ImageDigest) {
		built = as.builtBy[t.Node+"|"+strings.ToLower(t.Image)]
	}
	t.Origin = originOf(set.origin, t.Kind, cmp.Or(t.CoolifyGit, built), t.Own)
	t.OwnFolder, t.OwnLabels = set.folder, set.labels
	crit := LabelCriticality(set.criticality, t.Labels)
	role := set.role
	if role == "" {
		role = GuessRole(t.Kind, t.Image, t.Name)
	}
	stopped := t.Kind == KindContainer && relevance.Stopped(t.State)
	kernel := t.Kind == KindHost && len(t.kernelPkgs) > 0
	tTriage := as.in.triage[t.ID]
	// Le paquet d'un service qui écoute reste à examiner (relevance.Input.Listening). « Services
	// connus » seulement quand le relevé d'écoute de l'hôte est complet (host_listen) : le
	// catalogue ne reconnaît pas tous les démons, et un paquet à démon dont on ne sait pas s'il
	// écoute reste pertinent.
	listening := as.in.listening[t.ID]
	reach := as.in.reach[t.ID]
	known := as.in.known[t.ID] // seuls les hôtes ont un relevé d'écoute
	ft := &FindingTarget{
		TargetID: t.ID, Node: t.Node, TargetName: t.Name, CoolifyName: t.CoolifyName, CoolifyProject: t.CoolifyProject, Project: t.Project, ClusterName: t.ClusterName,
		Exposed: t.exposedFlag, ExposureUnsure: t.exposureUnsure(), Criticality: crit, Origin: t.Origin, Kind: t.Kind, Role: role, Outage: set.outage,
		Image: t.Image, ImageDigest: t.ImageDigest, TagMoved: t.TagMoved, CoolifyGit: t.CoolifyGit, BuiltFrom: built, Deploy: t.Deploy, rebootPending: t.rebootRequired,
		ImageSource: t.ImageSource, ImageRevision: t.ImageRevision,
		Folder: t.Folder, Labels: t.Labels,
	}
	for _, e := range as.in.osEnds[t.Source] {
		as.in.osTargets = append(as.in.osTargets, osTarget{ft: ft, sourceEnd: e})
	}
	ftPublic := publicTarget(ft, as.in.exposed[t.ID])
	from := len(as.all)
	start, startRead := "", false
	for k, a := range as.in.bySource[t.Source] {
		pft := pkgTarget(ft, ftPublic, as.in.exposed[t.ID], k.Name)
		tr := pkgTraits{
			container: t.Kind == KindContainer, stopped: stopped, listening: listening[k.Name], service: reach[k.Name],
			notBooted: kernel && notBootedKernel(t.kernelPkgs, k.Name, k.Version), servicesKnown: known,
		}
		if relevance.WantsStart(k.Ecosystem, k.Name) {
			if !startRead {
				start, startRead = t.start(), true
			}
			tr.start = start
		}
		for _, pv := range as.in.pvs[k] {
			as.add(pft, a, k, pv, tTriage, tr)
		}
	}
	as.cpeFindings(t.ID, ft, ftPublic, from, tTriage)
}

// pkgTraits : ce qui, du paquet dans sa cible, compte pour la pertinence.
type pkgTraits struct {
	container, stopped, notBooted bool
	listening                     bool   // ce paquet fournit un service de l'hôte qui écoute
	servicesKnown                 bool   // tous les paquets qui écoutent sur la cible sont connus (host_listen)
	service                       string // ce service est arrêté ou n'écoute qu'en local (relevance.Input.Service)
	cpe                           bool   // serveur rapproché par CPE (services_cpe.go)
	// start : la commande du conteneur, pour les seuls paquets qui en dépendent
	// (relevance.WantsStart) : pour les autres, le calcul reste partagé entre cibles.
	start string
}

// add ajoute le constat d'une faille d'un paquet.
func (as *assembly) add(pft *FindingTarget, a *pkgAgg, k PkgKey, pv pvRow, tTriage map[string]triageRow, tr pkgTraits) {
	v := as.in.vulns[pv.vuln]
	if v == nil {
		return
	}
	f := Finding{
		FindingTarget: pft, FindingVuln: v.findingVuln(), FindingPackage: a.findingPackage(k),
		Fixed: pv.fixed, FirstSeen: pv.firstSeen, Status: StatusOpen,
	}
	if t, ok := tTriage[v.id]; ok {
		f.Status, f.Note, f.Until = t.status, t.note, t.until
	}
	f.Priority = priority(f.Score, f.Severity, f.KEV, f.EPSS, f.Exposed, f.Criticality)
	ak := assessKey{pkg: a, vuln: v, third: f.Origin == OriginUsed, exposed: f.Exposed, unsure: f.ExposureUnsure, pkgTraits: tr}
	res := as.assess(ak, k, &f)
	f.Relevance, f.Reasons = res.Level, res.Reasons
	if res.NoContext() {
		f.Priority = min(f.Priority, MinPriority(PriorityUrgent)-1) // voir relevance.Result.NoContext
	}
	as.all = append(as.all, f)
}

// assess calcule la pertinence, une fois par clé.
func (as *assembly) assess(ak assessKey, k PkgKey, f *Finding) relevance.Result {
	if res, ok := as.assessed[ak]; ok {
		return res
	}
	a, v := ak.pkg, ak.vuln
	dn := as.in.distro[distroKey{k.Ecosystem, k.Name, v.id}]
	res := relevance.Assess(relevance.Input{
		Distro:        relevance.Distro{Status: dn.status, Note: dn.note},
		OtherPlatform: v.otherPlatform, Disputed: v.disputed, Fixed: f.Fixed,
		Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version, Locations: a.locs,
		Container: ak.container, Stopped: ak.stopped, NotBooted: ak.notBooted, Listening: ak.listening, ServicesKnown: ak.servicesKnown, Service: ak.service, ByCPE: ak.cpe, ThirdParty: ak.third, Exposed: f.Exposed, ExposureUnsure: ak.unsure, KEV: f.KEV, EPSS: f.EPSS, EPSSKnown: f.EPSSKnown,
		Published: f.Published, Summary: v.summary, Details: v.details, Vuln: v.features, Start: ak.start, Inherited: f.Inherited, LiveNotice: liveNotice(v.id),
		Facts: relevance.PkgFacts{DevOnly: a.dev, LayerCmd: a.layerCmd, Reach: a.reach, Linked: a.linked, Binaries: a.binaries(), Path: a.path},
		Now:   as.now,
	})
	as.assessed[ak] = res
	return res
}

// sortFindings range les constats dans l'ordre d'affichage : pertinence, priorité, score,
// nouveauté, puis noms (stable d'un calcul à l'autre). On trie des index, pas les constats
// eux-mêmes (plusieurs centaines d'octets chacun), puis on les permute une fois en place.
// Les critères numériques sont tassés dans un entier : la plupart des comparaisons
// s'arrêtent là, sans toucher aux chaînes. Les noms sont remplacés par leur rang
// alphabétique, tassé dans deux autres entiers : le tri ne compare plus que des nombres.
func sortFindings(all []Finding) {
	rankParts(all)
	order := make([]sortEntry, len(all))
	for i := range all {
		f := &all[i]
		order[i] = sortEntry{
			sortKey(f),
			f.FindingTarget.rankName<<42 | f.FindingPackage.rankName<<21 | f.rankID,
			f.rankVersion<<21 | f.rank, int32(i),
		}
	}
	slices.SortFunc(order, func(a, b sortEntry) int {
		return cmp.Or(cmp.Compare(a.k1, b.k1), cmp.Compare(a.k2, b.k2), cmp.Compare(a.k3, b.k3))
	})
	permute(all, order)
}

// rankParts range dans chaque partie partagée le rang alphabétique de ses noms. Une cible,
// une faille ou un paquet se classe une fois, quel que soit son nombre de constats : le tri
// ne hache plus aucune chaîne par constat.
func rankParts(all []Finding) {
	ts, vs, ps := map[*FindingTarget]bool{}, map[*FindingVuln]bool{}, map[*FindingPackage]bool{}
	for i := range all {
		ts[all[i].FindingTarget], vs[all[i].FindingVuln], ps[all[i].FindingPackage] = true, true, true
	}
	rankBy(ts, func(t *FindingTarget) string { return t.TargetName }, func(t *FindingTarget, r uint64) { t.rankName = r })
	rankBy(ts, func(t *FindingTarget) string { return t.TargetID }, func(t *FindingTarget, r uint64) { t.rankID = r })
	rankBy(vs, func(v *FindingVuln) string { return v.VulnID }, func(v *FindingVuln, r uint64) { v.rank = r })
	rankBy(ps, func(p *FindingPackage) string { return p.Package }, func(p *FindingPackage, r uint64) { p.rankName = r })
	rankBy(ps, func(p *FindingPackage) string { return p.Version }, func(p *FindingPackage, r uint64) { p.rankVersion = r })
}

// rankBy donne à chaque partie le rang de key(partie) parmi les valeurs distinctes.
func rankBy[P comparable](parts map[P]bool, key func(P) string, set func(P, uint64)) {
	r := make(ranker, len(parts))
	for p := range parts {
		r.add(key(p))
	}
	r.rank()
	for p := range parts {
		set(p, r[key(p)])
	}
}

type sortEntry struct {
	k1, k2, k3 uint64
	idx        int32
}

// permute place en j le constat all[order[j].idx], par cycles et en place : une seconde
// copie des constats coûtait 48 Mo pour 75 000 constats, jetés aussitôt.
func permute(all []Finding, order []sortEntry) {
	done := make([]bool, len(all))
	for i := range all {
		if done[i] {
			continue
		}
		first, j := all[i], i
		for {
			done[j] = true
			src := int(order[j].idx)
			if src == i {
				all[j] = first
				break
			}
			all[j] = all[src]
			j = src
		}
	}
}

// sortKey range les critères numériques de compareFindings, du plus fort au plus faible :
// pertinence (2 bits), priorité décroissante (7 bits), score décroissant au dixième
// (7 bits), première détection décroissante en secondes (le reste). Le tri complet
// équivaut à compareFindings, qui sert de référence aux tests.
func sortKey(f *Finding) uint64 {
	rank := uint64(min(max(relevance.Rank(f.Relevance), 0), 3))
	prio := uint64(100 - min(max(f.Priority, 0), 100))
	score := uint64(100 - min(max(int(math.Round(f.Score*10)), 0), 100))
	const maxSec = 1<<48 - 1
	sec := uint64(0)
	if !f.FirstSeen.IsZero() {
		sec = uint64(min(max(f.FirstSeen.Unix(), 0), maxSec))
	}
	return rank<<62 | prio<<55 | score<<48 | (maxSec - sec)
}

// ranker donne à chaque chaîne son rang dans l'ordre alphabétique (21 bits : deux
// millions de valeurs distinctes par champ, au-delà l'ordre des noms n'est plus garanti).
type ranker map[string]uint64

func (r ranker) add(s string) { r[s] = 0 }

func (r ranker) rank() {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for i, k := range keys {
		r[k] = uint64(min(i, 1<<21-1))
	}
}

// compareFindings est l'ordre d'affichage, écrit simplement (référence des tests).
func compareFindings(a, b *Finding) int {
	if d := relevance.Rank(a.Relevance) - relevance.Rank(b.Relevance); d != 0 {
		return d
	}
	if d := b.Priority - a.Priority; d != 0 {
		return d
	}
	if d := cmp.Compare(b.Score, a.Score); d != 0 {
		return d
	}
	if d := b.FirstSeen.Compare(a.FirstSeen); d != 0 {
		return d
	}
	if d := strings.Compare(a.TargetName, b.TargetName); d != 0 {
		return d
	}
	if d := strings.Compare(a.Package, b.Package); d != 0 {
		return d
	}
	if d := strings.Compare(a.TargetID, b.TargetID); d != 0 {
		return d
	}
	if d := strings.Compare(a.Version, b.Version); d != 0 {
		return d
	}
	return strings.Compare(a.VulnID, b.VulnID)
}

// snapshotBuilt est appelé après chaque calcul (journal, mesures).
var snapshotBuilt = func(d time.Duration, n int) {
	slog.Debug("constats recalculés", "durée", d.Round(time.Millisecond), "constats", n)
}

// priority calcule la priorité (0 à 100) d'un constat :
//   - gravité CVSS × 4 (40 au plus ; à défaut de score, une valeur par niveau) ;
//   - +30 si la faille est dans le catalogue KEV (exploitée en vrai) ;
//   - jusqu'à +20 selon la probabilité EPSS (plein à 50 %) ;
//   - +10 si la cible est exposée (port public ou domaine Coolify) ;
//   - +10 si la cible est marquée critique, -15 si elle est marquée faible.
func priority(score float64, severity string, kev bool, epss float64, exposed bool, criticality string) int {
	base := score
	if base <= 0 {
		switch severity {
		case osv.Critical:
			base = 9.5
		case osv.High:
			base = 7.5
		case osv.Medium:
			base = 5
		case osv.Low:
			base = 2.5
		default:
			base = 4
		}
	}
	p := base * 4
	if kev {
		p += 30
	}
	p += 20 * math.Min(1, epss/0.5)
	if exposed {
		p += 10
	}
	switch criticality {
	case CriticalityHigh:
		p += 10
	case CriticalityLow:
		p -= 15
	}
	return max(0, min(100, int(math.Round(p))))
}

// targetRow est une cible lue en base, avant les compteurs.
type targetRow struct {
	TargetSummary

	exposedFlag    bool
	kernelPkgs     []string // hôte : paquets du noyau qui tourne (vide : inconnu)
	rebootRequired bool
	// startCmd, imageStart : ce que lance le conteneur et son image, tels qu'enregistrés (voir
	// startOf), dépliés seulement pour un paquet dont la pertinence en dépend.
	startCmd, imageStart string
}

// exposureUnsure : la cible compte comme exposée sans qu'aucune adresse publique ne soit lue
// (ExposurePrivate) : son exposition n'est qu'une hypothèse, à vérifier.
func (t *targetRow) exposureUnsure() bool { return t.exposedFlag && t.Exposure == ExposurePrivate }

// start : la commande que lance la cible (relevance.StartCommand), "" si inconnue.
func (t *targetRow) start() string {
	if t.Kind != KindContainer || (t.startCmd == "" && t.imageStart == "") {
		return ""
	}
	command, args := parseStartCmd(t.startCmd)
	return startOf(t.imageStart, command, args)
}

func (s *Store) loadTargets(ctx context.Context, where string, args ...any) ([]targetRow, error) {
	var out []targetRow
	err := s.each(ctx, `
SELECT t.id, t.node, t.kind, t.name, t.image, t.source, t.state, t.public_ports, t.coolify_uuid, t.coolify_name,
	t.coolify_kind, t.coolify_project, t.coolify_fqdn, t.coolify_git, t.platform, t.own, t.present, t.last_seen, t.exposed, t.project, t.deploy, t.kernel_pkgs, t.reboot_required, t.image_digest,
	t.reboot_pkgs, t.restart_services, t.container_engine, t.addresses, t.cloud, t.tag_moved, t.built, t.livepatch, COALESCE(src.error, ''), COALESCE(src.scanned_at, ''), MAX(COALESCE(src.pkg_count, 0), 0),
	COALESCE(src.origin, ''), COALESCE(src.revision, ''), t.start_cmd, COALESCE(src.start, '')
FROM targets t LEFT JOIN sources src ON src.id = t.source
WHERE `+where+`
ORDER BY t.node, t.kind = 'container', t.platform, t.coolify_project = '', t.coolify_project, t.name`, func(r *sql.Rows) error {
		var ts targetRow
		var ports, seen, scanned, deploy, kernel, rebootPkgs, restart, addrs string
		if err := r.Scan(&ts.ID, &ts.Node, &ts.Kind, &ts.Name, &ts.Image, &ts.Source, &ts.State, &ports, &ts.CoolifyUUID,
			&ts.CoolifyName, &ts.CoolifyKind, &ts.CoolifyProject, &ts.CoolifyFQDN, &ts.CoolifyGit, &ts.Platform, &ts.Own,
			&ts.Present, &seen, &ts.exposedFlag, &ts.Project, &deploy, &kernel, &ts.rebootRequired, &ts.ImageDigest,
			&rebootPkgs, &restart, &ts.ContainerEngine, &addrs, &ts.Cloud, &ts.TagMoved, &ts.Built, &ts.Livepatch, &ts.SourceError, &scanned, &ts.Packages,
			&ts.ImageSource, &ts.ImageRevision, &ts.startCmd, &ts.imageStart); err != nil {
			return err
		}
		ts.PublicPorts, ts.Addresses = splitNonEmpty(ports, ","), splitNonEmpty(addrs, ",")
		ts.Deploy = parseDeploy(deploy)
		ts.kernelPkgs = splitNonEmpty(kernel, "\n")
		ts.RebootRequired = ts.rebootRequired
		ts.RebootPkgs, ts.RestartServices = splitNonEmpty(rebootPkgs, "\n"), splitNonEmpty(restart, "\n")
		ts.LastSeen, ts.ScannedAt = ParseTime(seen), ParseTime(scanned)
		out = append(out, ts)
		return nil
	}, args...)
	return out, err
}

// each exécute une requête et appelle fn pour chaque ligne.
func (s *Store) each(ctx context.Context, q string, fn func(*sql.Rows) error, args ...any) error {
	return eachRow(ctx, s.db, fn, q, args...)
}

// querier : une base ou une transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// eachRow appelle fn pour chaque ligne, puis ferme le curseur : une transaction peut
// enchaîner sur une autre requête (une seule connexion SQLite).
func eachRow(ctx context.Context, q querier, fn func(*sql.Rows) error, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// idsNotIn : les valeurs de la première colonne de query absentes de keep.
func idsNotIn(ctx context.Context, q querier, keep map[string]bool, query string, args ...any) ([]string, error) {
	var out []string
	err := eachRow(ctx, q, func(rows *sql.Rows) error {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if !keep[id] {
			out = append(out, id)
		}
		return nil
	}, query, args...)
	return out, err
}

// execEach exécute chaque requête (un seul paramètre) pour chaque valeur.
func execEach(ctx context.Context, tx *sql.Tx, values []string, queries ...string) error {
	for _, v := range values {
		for _, q := range queries {
			if _, err := tx.ExecContext(ctx, q, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- Lecture ----

// matcher renvoie le test d'appartenance d'un constat au filtre (sans limite ni décalage).
func (*snapshot) matcher(f FindingFilter) func(*Finding) bool {
	m := &findingMatch{f: f, minPrio: MinPriority(f.Priority), q: strings.ToLower(strings.TrimSpace(f.Query)), now: time.Now()}
	return m.match
}

// findingMatch est un filtre de constats prêt à servir.
type findingMatch struct {
	f       FindingFilter
	minPrio int
	q       string // recherche, en minuscules
	now     time.Time
}

func (m *findingMatch) match(x *Finding) bool {
	return m.fields(x) && m.state(x) && m.text(x)
}

// fields : projet, gravité, correctif, exploitation, priorité.
func (m *findingMatch) fields(x *Finding) bool {
	f := m.f
	switch {
	case f.Project != "" && x.Project != f.Project,
		f.Severity != "" && x.Severity != f.Severity,
		f.WaitingOnly && x.Fixed != "",
		f.FixableOnly && x.Fixed == "",
		f.KEVOnly && !x.KEV:
		return false
	}
	return x.Priority >= m.minPrio
}

// state : suivi (écarté ou non), pertinence, nouveauté.
func (m *findingMatch) state(x *Finding) bool {
	f := m.f
	dismissed := dismissedAt(x, m.now)
	if f.Dismissed && !dismissed || !f.Dismissed && !f.All && dismissed {
		return false
	}
	return x.matches(f.Relevance) && (f.Since.IsZero() || !x.FirstSeen.Before(f.Since))
}

// text : la recherche, dans l'identifiant, le paquet, le résumé ou les CVE.
func (m *findingMatch) text(x *Finding) bool {
	q := m.q
	return q == "" || containsFold(x.VulnID, q) || containsFold(x.Package, q) || containsFold(x.Summary, q) ||
		slices.ContainsFunc(x.CVEs, func(c string) bool { return containsFold(c, q) }) ||
		slices.ContainsFunc(x.Refs, func(c string) bool { return containsFold(c, q) })
}

// each visite sans copie les constats du filtre (limite et décalage ignorés) : pour ceux qui
// parcourent tout, copier 30 000 constats volumineux coûte plus que leur traitement. fn ne
// doit ni garder le pointeur ni modifier le constat.
func (sn *snapshot) each(f FindingFilter, fn func(*Finding)) {
	match := sn.matcher(f)
	sn.walk(f, func(i int) bool {
		if x := &sn.findings[i]; match(x) {
			fn(x)
		}
		return true
	})
}

// filter applique un filtre à l'instantané. Le résultat est une nouvelle tranche :
// l'appelant peut la trier ou la tronquer. Les tranches internes des constats
// (Locations, CVEs, Reasons) sont partagées et ne doivent pas être modifiées.
func (sn *snapshot) filter(f FindingFilter) []Finding {
	var out []Finding
	sn.selectInto(f, func(x *Finding) int { out = append(out, *x); return len(out) })
	return out
}

// refs : comme filter, sans copie.
func (sn *snapshot) refs(f FindingFilter) []*Finding {
	var out []*Finding
	sn.selectInto(f, func(x *Finding) int { out = append(out, x); return len(out) })
	return out
}

// select_ passe à keep les constats retenus (décalage et limite appliqués) ; keep renvoie le
// nombre de constats gardés jusque-là.
func (sn *snapshot) selectInto(f FindingFilter, keep func(*Finding) int) {
	limit := f.Limit
	if limit <= 0 {
		limit = 500
	}
	match := sn.matcher(f)
	skip := max(f.Offset, 0)
	sn.walk(f, func(i int) bool {
		x := &sn.findings[i]
		if !match(x) {
			return true
		}
		if skip > 0 {
			skip--
			return true
		}
		return keep(x) < limit
	})
}

// walk passe à visit les index des constats candidats (ceux de la cible, de la faille, ou
// tous), jusqu'à ce qu'il réponde false.
func (sn *snapshot) walk(f FindingFilter, visit func(int) bool) {
	switch {
	case f.TargetID != "":
		visitWhile(sn.byTarget[f.TargetID], func(i int) bool {
			return f.VulnID != "" && sn.findings[i].VulnID != f.VulnID || visit(i)
		})
	case f.VulnID != "":
		visitWhile(sn.byVuln[f.VulnID], visit)
	default:
		for i := range sn.findings {
			if !visit(i) {
				return
			}
		}
	}
}

// visitWhile passe les index à visit jusqu'à ce qu'il réponde false.
func visitWhile(idx []int, visit func(int) bool) {
	for _, i := range idx {
		if !visit(i) {
			return
		}
	}
}

// containsFold cherche q (déjà en minuscules) dans s sans tenir compte de la casse ASCII,
// comme LIKE de SQLite.
func containsFold(s, q string) bool {
	if len(q) > len(s) {
		return false
	}
	for i := 0; i+len(q) <= len(s); i++ {
		j := 0
		for ; j < len(q); j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != q[j] {
				break
			}
		}
		if j == len(q) {
			return true
		}
	}
	return false
}

func dismissedAt(f *Finding, now time.Time) bool {
	return f.Status == StatusAccepted || f.Status == StatusFalsePositive || (f.Status == StatusPostponed && f.Until.After(now))
}

// overviewOf calcule la vue d'ensemble, une fois par instantané.
func (sn *snapshot) overviewOf() Overview {
	sn.overviewOnce.Do(func() { sn.overview = sn.computeOverview() })
	o := sn.overview
	o.Targets = slices.Clone(o.Targets) // l'appelant peut trier sa copie
	return o
}

func (sn *snapshot) computeOverview() Overview {
	acc := overviewAcc{
		o:   Overview{Targets: slices.Clone(sn.targets), Feeds: sn.feeds, Sources: sn.sources},
		per: make(map[pairKey]int32, len(sn.findings)),
	}
	now := time.Now()
	for i := range sn.findings {
		acc.add(&sn.findings[i], now)
	}
	return acc.finish()
}

// pairState : une faille sur une cible, tous paquets confondus.
type pairState struct {
	target     string
	sev, level string
	fixable    bool
}

// pairKey : le couple (cible, faille) par ses parties partagées, une seule par cible et par
// faille dans un instantané : comparer deux pointeurs coûte moins que hacher deux chaînes.
type pairKey struct {
	t *FindingTarget
	v *FindingVuln
}

type overviewAcc struct {
	o      Overview
	per    map[pairKey]int32 // couple → index dans states
	states []pairState       // dans l'ordre d'apparition des couples
}

func (acc *overviewAcc) add(f *Finding, now time.Time) {
	o := &acc.o
	if dismissedAt(f, now) {
		o.Dismissed++
		return
	}
	if f.Priority >= MinPriority(PriorityUrgent) {
		o.Urgent++
		if f.Relevance == relevance.Relevant {
			o.UrgentRelevant++
		}
	}
	if f.KEV {
		o.Exploited++
	}
	// Une faille présente sur plusieurs paquets d'une cible compte une fois, pertinente
	// dès qu'un seul de ces paquets l'est, corrigeable dès qu'un correctif existe pour l'un.
	k := pairKey{f.FindingTarget, f.FindingVuln}
	i, seen := acc.per[k]
	if !seen {
		acc.per[k] = int32(len(acc.states)) //nolint:gosec // G115 : moins de 2^31 constats
		acc.states = append(acc.states, pairState{f.TargetID, f.Severity, f.Relevance, f.Fixed != ""})
		return
	}
	st := &acc.states[i]
	st.fixable = st.fixable || f.Fixed != ""
	if relevance.Rank(f.Relevance) < relevance.Rank(st.level) {
		st.level = f.Relevance
	}
}

// finish reporte les couples comptés sur leur cible et sur l'ensemble.
func (acc *overviewAcc) finish() Overview {
	o := &acc.o
	idx := make(map[string]int, len(o.Targets))
	for i, t := range o.Targets {
		idx[t.ID] = i
		o.Packages += t.Packages
	}
	for j := range acc.states {
		st := &acc.states[j]
		i, ok := idx[st.target]
		if !ok {
			continue
		}
		t := &o.Targets[i]
		addCount(&t.Counts, st.sev, st.fixable)
		addCount(&o.Counts, st.sev, st.fixable)
		if relevance.Noise(st.level) {
			t.Noise++
			o.Noise++
			continue
		}
		addCount(&t.Relevant, st.sev, st.fixable)
		addCount(&o.Relevant, st.sev, st.fixable)
	}
	return *o
}

// has indique si le couple (cible, faille) est un constat présent.
func (sn *snapshot) has(target, vuln string) bool {
	sn.presentOnce.Do(func() {
		sn.present = make(map[[2]string]bool, len(sn.findings))
		for _, f := range sn.findings {
			sn.present[[2]string{f.TargetID, f.VulnID}] = true
		}
	})
	return sn.present[[2]string{target, vuln}]
}

// Risks classe les cibles de la plus menacée à la moins menacée (voir RiskRanking),
// calculé une fois par instantané.
func (s *Store) Risks(ctx context.Context) ([]ProjectRisk, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return nil, err
	}
	sn.risksOnce.Do(func() {
		// RiskRanking ne regarde que les constats pertinents et non écartés : inutile de copier les autres.
		now := time.Now()
		var fs []Finding
		for i := range sn.findings {
			if f := &sn.findings[i]; f.Relevance == relevance.Relevant && !dismissedAt(f, now) {
				fs = append(fs, *f)
			}
		}
		sn.risks = RiskRanking(fs)
	})
	return slices.Clone(sn.risks), nil
}

// Recent compte les failles pertinentes distinctes apparues depuis since et renvoie les
// top plus pressants de ces constats, sans copier toute la liste.
func (s *Store) Recent(ctx context.Context, since time.Time, top int) (int, []Finding, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return 0, nil, err
	}
	now := time.Now()
	seen := map[string]bool{}
	var out []Finding
	for i := range sn.findings {
		f := &sn.findings[i]
		if f.Relevance != relevance.Relevant || dismissedAt(f, now) || f.FirstSeen.IsZero() || f.FirstSeen.Before(since) {
			continue
		}
		seen[f.VulnID] = true
		if len(out) < top {
			out = append(out, *f)
		}
	}
	return len(seen), out, nil
}
