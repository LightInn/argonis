// Commande locks : le parc du banc des verrous d'écriture (storetest.Fleet), pour vérifier
// avec les vrais binaires que le dashboard démarre et répond pendant un tour du collecteur, et
// que le collecteur ne perd aucune écriture pendant l'envoi d'un gros secondaire. Voir
// tools/perf/locks.sh.
//
//	locks seed <base.db> [n] [gap]   crée la base du banc (premier tour, envoi du secondaire, rapprochement) ;
//	                                 gap : une fiche du noyau introuvable chez OSV (404), comme en mode « gap »
//	locks osv <adresse>              joue l'API d'OSV : toutes les fiches paraissent modifiées à chaque requête
//	                                 (PUT /mode « stable » : plus aucune ne change ; « touch » : de nouveau toutes ;
//	                                 « gap » : stable, et une fiche du noyau introuvable, en 404)
//	locks resend <base.db> [n] [toujours]  renvoie l'inventaire inchangé des secondaires, comme le
//	                                 dashboard le reçoit (toujours : demande un rapprochement à chaque envoi,
//	                                 comme avant ingest.Receive)
//	locks findings <base.db>         affiche le nombre de constats de la base
//	locks request <base.db> <type>   demande une analyse au collecteur (full ou match)
//	locks wait <base.db> <état>      attend une analyse dans cet état (running, done), au plus 5 min
//	locks ingest <base.db>           reçoit l'envoi complet du secondaire, comme le dashboard
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage : locks seed|osv|request|wait|ingest …")
		os.Exit(2)
	}
	ctx := context.Background()
	var err error
	switch os.Args[1] {
	case "seed": // seed base [secondaires] [gap] : 3 secondaires pour le banc trois fois plus gros
		var n int
		if n, err = secondaries(); err == nil {
			err = seed(ctx, os.Args[2], n, arg(4) == modeGap)
		}
	case "osv": // osv adresse [secondaires] : le même nombre qu'au seed
		var n int
		if n, err = secondaries(); err == nil {
			err = serveOSV(os.Args[2], n)
		}
	case "hold": // hold base secondes : une mise à niveau à faire, et le verrou d'écriture tenu
		var secs int
		if secs, err = strconv.Atoi(arg3()); err == nil {
			err = hold(ctx, os.Args[2], time.Duration(secs)*time.Second)
		}
	default:
		err = storeCommand(ctx, os.Args[1], os.Args[2])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "locks :", err)
		os.Exit(1)
	}
}

// storeCommand : les commandes qui lisent ou écrivent la base du banc.
func storeCommand(ctx context.Context, cmd, path string) error {
	var fn func(st *store.Store) error
	switch cmd {
	case "request":
		if arg3() == "" {
			return errors.New("type d'analyse manquant (full ou match)")
		}
		fn = func(st *store.Store) error { return st.RequestScan(ctx, arg3()) }
	case "wait":
		fn = func(st *store.Store) error { return wait(ctx, st, arg3()) }
	case "findings":
		fn = func(st *store.Store) error {
			fs, err := st.FindingRefs(ctx, store.FindingFilter{Limit: 1 << 30})
			fmt.Println(len(fs))
			return err
		}
	case "ingest":
		fn = func(st *store.Store) error { return ingestAll(ctx, st) }
	case "resend":
		n, err := secondaries()
		if err != nil {
			return err
		}
		fn = func(st *store.Store) error { return resend(ctx, st, n, arg(4) == "toujours") }
	default:
		return fmt.Errorf("commande inconnue : %s", cmd)
	}
	return withStore(ctx, path, fn)
}

// modeGap : le mode où une fiche du noyau est introuvable (seed, PUT /mode).
const modeGap = "gap"

// stateRunning : une analyse en cours.
const stateRunning = "running"

// secondaries : le nombre de secondaires du parc, troisième argument (1 par défaut).
func secondaries() (int, error) {
	if arg3() == "" {
		return 1, nil
	}
	return strconv.Atoi(arg3())
}

// arg3 renvoie le troisième argument ("" s'il manque : la commande le refuse).
func arg3() string { return arg(3) }

// arg renvoie l'argument i ("" s'il manque).
func arg(i int) string {
	if len(os.Args) <= i {
		return ""
	}
	return os.Args[i]
}

// gapID : la fiche que le mode « gap » rend introuvable, une faille du noyau des secondaires.
func gapID(ctx context.Context, f *storetest.Fleet) string {
	k := f.Secondary.Host.Packages[0]
	refs, _ := f.QueryBatch(ctx, []osv.Package{{Ecosystem: k.Ecosystem, Name: k.Name, Version: k.Version}})
	return refs[0][len(refs[0])/2].ID
}

// gappyOSV : le parc, sauf une fiche introuvable.
type gappyOSV struct {
	*storetest.Fleet

	gap string
}

func (g gappyOSV) GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	if id == g.gap {
		return nil, nil, fmt.Errorf("%s : HTTP 404", id)
	}
	return g.Fleet.GetVuln(ctx, id)
}

// resend renvoie l'inventaire de chaque secondaire, inchangé, comme le dashboard le reçoit.
func resend(ctx context.Context, st *store.Store, n int, always bool) error {
	f := storetest.NewFleetScaled(1, n)
	for _, sec := range f.Secondaries {
		matched, err := ingest.Receive(ctx, st, sec.Node, sec)
		if err != nil {
			return err
		}
		if always && !matched {
			matched = true
			if err := st.RequestScan(ctx, collector.KindMatch); err != nil {
				return err
			}
		}
		fmt.Printf("%s : inventaire renvoyé, rapprochement demandé : %v\n", sec.Node, matched)
	}
	return nil
}

func withStore(ctx context.Context, path string, f func(*store.Store) error) (err error) {
	st, err := store.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	return f(st)
}

// fleetRuntime : les conteneurs du principal ; l'export d'une image écrit son identifiant.
type fleetRuntime struct{ f *storetest.Fleet }

func (r fleetRuntime) Containers(context.Context) ([]docker.Container, error) {
	out := make([]docker.Container, 0, len(r.f.Local))
	for _, c := range r.f.Local {
		out = append(out, docker.Container{Name: c.Name, Image: c.Image, ImageID: c.ImageID, State: c.State, PublicPorts: c.PublicPorts})
	}
	return out, nil
}

func (fleetRuntime) SaveImage(_ context.Context, id, dir string) (string, error) {
	p := filepath.Join(dir, strings.TrimPrefix(id, "sha256:")+".tar")
	return p, os.WriteFile(p, []byte(id), 0o600)
}

func toInventory(ps []report.Package) []inventory.Package {
	out := make([]inventory.Package, len(ps))
	for i, p := range ps {
		out[i] = inventory.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Location, DevOnly: p.DevOnly, Dep: p.Dep}
	}
	return out
}

// seed passe le parc par le vrai code : tour complet du principal, envoi du secondaire,
// rapprochement. La base a alors une analyse complète réussie à l'instant.
func seed(ctx context.Context, path string, secondaries int, gap bool) error {
	f := storetest.NewFleetScaled(1, secondaries)
	var api collector.OSVAPI = f
	if gap {
		api = gappyOSV{Fleet: f, gap: gapID(ctx, f)}
	}
	tmp, err := os.MkdirTemp("", "locks")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	return withStore(ctx, path, func(st *store.Store) error {
		if err := joinAll(ctx, st, f); err != nil {
			return err
		}
		c := &collector.Collector{Store: st, OSV: api, Node: f.Primary, Version: "test", Interval: time.Hour}
		c.Inventorier = collector.Inventorier{
			Runtime: fleetRuntime{f}, HostRoot: tmp, HostName: f.Primary, TmpDir: tmp,
			ScanHost: func(context.Context, string) ([]inventory.Package, error) { return toInventory(f.Host), nil },
			ScanImage: func(_ context.Context, tar string) ([]inventory.Package, error) {
				id, err := os.ReadFile(tar)
				return toInventory(f.Images[string(id)]), err
			},
		}
		var partial *collector.PartialError
		if err := c.Run(ctx, collector.KindFull); err != nil && !errors.As(err, &partial) {
			return err
		}
		if err := ingestSecondaries(ctx, st, f); err != nil {
			return err
		}
		if err := c.Run(ctx, collector.KindMatch); err != nil && !errors.As(err, &partial) {
			return err
		}
		// Le tour « full » le plus récent date de maintenant : le collecteur réel n'en relance pas.
		id, err := st.StartScan(ctx, collector.KindFull)
		if err != nil {
			return err
		}
		return st.FinishScan(ctx, id, "ok", "")
	})
}

// hold retire l'index vulns_sheet (Open le recrée : une écriture de mise à niveau à faire),
// puis tient le verrou d'écriture d de plus, comme un collecteur qui migre une grosse base.
// « tenu » s'affiche quand le verrou est pris.
func hold(ctx context.Context, path string, d time.Duration) error {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `DROP INDEX IF EXISTS vulns_sheet`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	fmt.Println("tenu")
	time.Sleep(d)
	_, err = conn.ExecContext(ctx, `COMMIT`)
	return err
}

// joinAll enregistre les secondaires du parc.
func joinAll(ctx context.Context, st *store.Store, f *storetest.Fleet) error {
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		return err
	}
	for _, sec := range f.Secondaries {
		if err := st.JoinNode(ctx, secret, sec.Node, "clé", "test"); err != nil {
			return err
		}
	}
	return nil
}

// ingestSecondaries enregistre l'envoi complet de chaque secondaire.
func ingestSecondaries(ctx context.Context, st *store.Store, f *storetest.Fleet) error {
	for _, sec := range f.Secondaries {
		if err := ingest.Apply(ctx, st, sec.Node, store.RoleSecondary, sec); err != nil {
			return err
		}
	}
	return nil
}

// serveOSV joue OSV. Chaque requête groupée annonce toutes les fiches modifiées à l'instant :
// un rapprochement les télécharge et les réécrit toutes, le pire cas pour les verrous. En mode
// « stable » (PUT /mode), les fiches gardent leur date : un rapprochement où rien ne change.
func serveOSV(addr string, secondaries int) error {
	f := storetest.NewFleetScaled(1, secondaries)
	var stable, gapped atomic.Bool
	gap := gapID(context.Background(), f)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !stable.Load() {
			f.Touch(f.Vulns(), time.Now().UTC())
		}
		pkgs := make([]osv.Package, len(req.Queries))
		for i, q := range req.Queries {
			pkgs[i] = osv.Package{Ecosystem: q.Package.Ecosystem, Name: q.Package.Name, Version: q.Version}
		}
		refs, _ := f.QueryBatch(r.Context(), pkgs)
		type vuln struct {
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
		}
		type result struct {
			Vulns []vuln `json:"vulns"`
		}
		resp := struct {
			Results []result `json:"results"`
		}{Results: make([]result, len(refs))}
		for i, rs := range refs {
			for _, ref := range rs {
				resp.Results[i].Vulns = append(resp.Results[i].Vulns, vuln{ref.ID, ref.Modified})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("PUT /mode", setMode(&stable, &gapped))
	mux.HandleFunc("GET /v1/vulns/{id}", serveVuln(f, gap, &gapped))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

// serveVuln : GET /v1/vulns/{id}, la fiche du parc ; en mode « gap », gap répond 404.
func serveVuln(f *storetest.Fleet, gap string, gapped *atomic.Bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := f.Raw(r.PathValue("id"))
		if err != nil || (gapped.Load() && r.PathValue("id") == gap) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw) //nolint:gosec // G705 : fiche JSON générée par le banc, servie en application/json
	}
}

// setMode : PUT /mode, « stable » (les fiches gardent leur date), « touch » (toutes modifiées)
// ou « gap » (stable, une fiche du noyau introuvable).
func setMode(stable, gapped *atomic.Bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 16))
		switch m := string(b); m {
		case "stable", "touch", modeGap:
			stable.Store(m != "touch")
			gapped.Store(m == modeGap)
		default:
			http.Error(w, "mode : stable, touch ou gap", http.StatusBadRequest)
		}
	}
}

// wait attend une analyse en cours (running) ou la fin de la dernière (done).
func wait(ctx context.Context, st *store.Store, state string) error {
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		scans, err := st.Scans(ctx, store.WholeFleet, 1)
		if err != nil {
			return err
		}
		if len(scans) > 0 {
			sc := scans[0]
			switch {
			case state == stateRunning && sc.Status == stateRunning:
				return nil
			case state == "done" && sc.Status != stateRunning && sc.Kind == collector.KindMatch:
				fmt.Printf("analyse %d : %s en %s, %s\n", sc.ID, sc.Status, sc.FinishedAt.Sub(sc.StartedAt).Round(time.Second), sc.Message)
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("pas d'analyse %s après 5 min", state)
}

// ingestAll reçoit l'envoi du secondaire avec toutes ses images (reconstruites : tout est
// réécrit), comme le dashboard le fait pour un secondaire.
func ingestAll(ctx context.Context, st *store.Store) error {
	f := storetest.NewFleet(1)
	r := f.Secondary
	r.Images = map[string]report.Inventory{}
	for id, inv := range f.Secondary.Images {
		ps := append([]report.Package(nil), inv.Packages...)
		for i := range ps {
			ps[i].LayerCmd = "RUN build " + time.Now().Format(time.RFC3339Nano) // l'image a changé
		}
		r.Images[id] = report.Inventory{Packages: ps}
	}
	start := time.Now()
	if err := ingest.Apply(ctx, st, r.Node, store.RoleSecondary, r); err != nil {
		return err
	}
	if err := st.RequestScan(ctx, collector.KindMatch); err != nil {
		return err
	}
	fmt.Printf("envoi du secondaire reçu en %s\n", time.Since(start).Round(time.Millisecond))
	return nil
}
