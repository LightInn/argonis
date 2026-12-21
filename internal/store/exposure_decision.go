package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Décision « cette cible n'est pas exposée » (issue 36).
//
// Argonis devine l'exposition par l'adresse d'écoute et les adresses qu'il lit ; il ne voit ni
// le pare-feu ni le NAT. Quand il se trompe, l'utilisateur le dit, sur la cible ou sur son geste
// « expose » (faux positif) : les constats de la cible gardent leur statut mais perdent le bonus
// d'exposition et la raison « exposed », et ses gestes « expose » sortent des urgents, listés à
// part avec la décision. La décision vaut pour l'exposition telle qu'elle était ce jour-là : ses
// ports publiés ou en écoute publique, et ses adresses publiques. Elle tombe d'elle-même dès qu'un
// port s'ajoute ou qu'une adresse publique apparaît ; qu'un port disparaisse ne la fait pas
// tomber. Chaque décision va à l'historique des décisions sur les gestes.

const exposureDecisionSchema = `
CREATE TABLE IF NOT EXISTS exposure_decisions (
	target_id TEXT PRIMARY KEY,
	note TEXT NOT NULL DEFAULT '',
	surface TEXT NOT NULL DEFAULT '',
	public TEXT NOT NULL DEFAULT '',
	decided_at TEXT NOT NULL,
	decided_by TEXT NOT NULL DEFAULT ''
);
`

// ExposureDecision : la décision « pas exposée » posée sur une cible.
type ExposureDecision struct {
	Note      string
	DecidedAt time.Time
	// Lapsed : l'exposition a changé depuis (nouveau port, adresse publique) ; la cible compte de
	// nouveau comme exposée. Why dit pourquoi.
	Lapsed bool
	Why    string
}

// exposureRow : une décision enregistrée et l'exposition de la cible ce jour-là.
type exposureRow struct {
	ExposureDecision

	surface, public map[string]bool
}

// ErrNoTarget : la cible n'est pas (ou plus) présente.
var ErrNoTarget = fmt.Errorf("%w : cible inconnue ou absente", ErrInvalid)

// exposureKey : l'identifiant, dans l'historique, d'une décision posée sur la cible elle-même.
func exposureKey(targetID string) string { return "exposure|" + targetID }

// exposable : quelque chose expose la cible (surfaceOf non vide), sans rien allouer.
func exposable(t *TargetSummary, hs []HostService, admin []report.AdminListen) bool {
	return Exposed(t.PublicPorts, t.CoolifyFQDN) || len(admin) > 0 || slices.ContainsFunc(hs, func(h HostService) bool {
		return h.Public && services.Public(h.Listen)
	})
}

// surfaceOf : ce qui expose la cible (ses ports publiés hors boucle locale, les écoutes publiques
// de ses services et de ses interfaces d'administration, son domaine Coolify) et ses adresses
// publiques connues (celles de sa machine pour un conteneur qui ne dit pas les siennes). Vide :
// rien d'exposé.
func surfaceOf(t *TargetSummary, hs []HostService, admin []report.AdminListen, machine []string) (surface, public []string) {
	for _, p := range t.PublicPorts {
		if Exposed([]string{p}, "") {
			surface = append(surface, p)
		}
	}
	for i := range hs {
		if hs[i].Public {
			surface = appendPublicListen(surface, &hs[i])
		}
	}
	surface = append(surface, adminSurface(admin)...)
	if fqdn := strings.TrimSpace(t.CoolifyFQDN); fqdn != "" {
		surface = append(surface, "domaine "+fqdn)
	}
	addrs := t.Addresses
	if t.Kind == KindContainer && len(addrs) == 0 {
		addrs = machine
	}
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil && services.PublicIP(a) {
			public = append(public, s)
		}
	}
	return surface, public
}

// appendPublicListen ajoute les écoutes publiques d'un service (« postgresql 0.0.0.0:5432 »).
func appendPublicListen(surface []string, h *HostService) []string {
	for _, l := range h.Listen {
		if services.PublicAddr(l) {
			surface = append(surface, h.Name+" "+l)
		}
	}
	return surface
}

// applyExposureDecision : la décision enregistrée sur la cible, tombée ou non selon son
// exposition d'aujourd'hui ; tant qu'elle tient, la cible et ses services ne donnent plus le
// bonus d'exposition.
func applyExposureDecision(t *targetRow, hs []HostService, admin []report.AdminListen, machine []string, d exposureRow) {
	dec := d.ExposureDecision
	surface, public := surfaceOf(&t.TargetSummary, hs, admin, machine)
	if p := firstNew(lineSetOf(surface), d.surface); p != "" {
		dec.Why = p + " est exposé depuis la décision"
	} else if a := firstNew(lineSetOf(public), d.public); a != "" {
		dec.Why = "adresse publique " + a + " depuis la décision"
	}
	dec.Lapsed = dec.Why != ""
	t.NotExposed = &dec
	if dec.Lapsed {
		return
	}
	t.exposedFlag = false
	for j := range hs {
		hs[j].dismissed = true
	}
}

func lineSetOf(xs []string) map[string]bool {
	out := make(map[string]bool, len(xs))
	for _, x := range xs {
		out[x] = true
	}
	return out
}

// loadExposure lit les services et les décisions « pas exposée », puis range chaque cible et
// décide de son exposition (placeAndExpose).
func (s *Store) loadExposure(ctx context.Context, in *snapInputs) error {
	var err error
	if in.services, err = s.loadServices(ctx, time.Now()); err != nil {
		return err
	}
	if in.notExposed, err = s.loadExposureDecisions(ctx); err != nil {
		return err
	}
	if in.hostListen, err = s.loadHostListen(ctx); err != nil {
		return err
	}
	in.placeAndExpose()
	return nil
}

// loadExposureDecisions lit les décisions « pas exposée », par cible.
func (s *Store) loadExposureDecisions(ctx context.Context) (map[string]exposureRow, error) {
	out := map[string]exposureRow{}
	err := s.each(ctx, `SELECT target_id, note, surface, public, decided_at FROM exposure_decisions`, func(r *sql.Rows) error {
		var id, surface, public, at string
		var d exposureRow
		if err := r.Scan(&id, &d.Note, &surface, &public, &at); err != nil {
			return err
		}
		d.DecidedAt = ParseTime(at)
		d.surface, d.public = lineSet(surface), lineSet(public)
		out[id] = d
		return nil
	})
	return out, err
}

// SetExposureDecision dit qu'une cible n'est pas exposée (exposed faux, note requise, gardée
// dans l'historique) ou retire cette décision (exposed vrai). La cible doit exposer quelque
// chose aujourd'hui : c'est ce qui est gardé pour savoir quand la décision tombe.
func (s *Store) SetExposureDecision(ctx context.Context, targetID string, exposed bool, note string) error {
	return s.setExposureDecision(ctx, targetID, exposed, note, "", "")
}

// setExposureDecision : SetExposureDecision, posée par la cible ou par un de ses gestes
// « expose » (actionID et title : ceux du geste, pour l'historique).
func (s *Store) setExposureDecision(ctx context.Context, targetID string, exposed bool, note, actionID, title string) error {
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	if !exposed && note == "" {
		return ErrNote
	}
	sn, err := s.snapAll(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(sn.targets, func(t TargetSummary) bool { return t.ID == targetID })
	if i < 0 {
		return ErrNoTarget
	}
	t := &sn.targets[i]
	if !exposed && !t.Exposable {
		return fmt.Errorf("%w : rien n'est exposé sur cette cible", ErrInvalid)
	}
	surface, public := surfaceOf(t, sn.services[t.ID], sn.hostListen[t.ID].admin, sn.machineAddrs(t.Node))
	status := StatusFalsePositive
	if exposed {
		status = StatusOpen
	}
	if actionID == "" {
		actionID, title = exposureKey(targetID), exposureTitle(t, exposed)
	}
	defer s.InvalidateReadCache()
	row := exposureWrite{target: targetID, note: note, surface: lines(lineSetOf(surface)), public: lines(lineSetOf(public)), action: actionID, title: title, status: status}
	return s.tx(ctx, func(tx *sql.Tx) error { return row.write(ctx, tx) })
}

// exposureWrite : une décision « pas exposée » à écrire (status open : à retirer) et sa ligne
// d'historique.
type exposureWrite struct {
	target, note, surface, public, action, title, status string
}

// write l'enregistre, avec son auteur, et la garde dans l'historique.
func (w *exposureWrite) write(ctx context.Context, tx *sql.Tx) error {
	by, err := actorLabel(ctx, tx)
	if err != nil {
		return err
	}
	ts := now()
	if w.status == StatusOpen {
		_, err = tx.ExecContext(ctx, `DELETE FROM exposure_decisions WHERE target_id=?`, w.target)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO exposure_decisions(target_id, note, surface, public, decided_at, decided_by) VALUES (?, ?, ?, ?, ?, ?)`,
			w.target, w.note, w.surface, w.public, ts, by)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO action_decision_log(action_id, title, status, note, until, at, decided_by) VALUES (?, ?, ?, ?, '', ?, ?)`,
		w.action, w.title, w.status, w.note, ts, by)
	return err
}

// notExposedGesture : un faux positif sur un geste « expose » est la décision « pas exposée » de
// sa cible ; refusé sur tout autre geste.
func (s *Store) notExposedGesture(ctx context.Context, a *Action, note string) error {
	if a.Kind != ActExpose || len(a.Targets) != 1 {
		return fmt.Errorf("%w : statut %q (un geste se décide : en cours, report, risque accepté ; faux positif seulement pour une exposition)", ErrInvalid, StatusFalsePositive)
	}
	return s.setExposureDecision(ctx, a.Targets[0].ID, false, note, a.ID, a.Title)
}

// machineAddrs : les adresses de la machine node (sa cible hôte ; nil : inconnues).
func (sn *snapshot) machineAddrs(node string) []string {
	for i := range sn.targets {
		if h := &sn.targets[i]; h.Kind == KindHost && h.Node == node {
			return h.Addresses
		}
	}
	return nil
}

// exposureTitle : la ligne d'historique d'une décision posée sur la cible elle-même.
func exposureTitle(t *TargetSummary, exposed bool) string {
	if exposed {
		return "Exposition de " + nameOr(t.CoolifyName, t.Name) + " : décision « pas exposée » retirée"
	}
	return "Exposition de " + nameOr(t.CoolifyName, t.Name) + " : pas exposée"
}

// applyExposureDecision pose sur un geste « expose » la décision « pas exposée » de sa cible, et
// dit si elle tient (le geste sort alors des urgents). Ses failles ne sont pas tues : elles
// restent réelles, seule leur exposition était fausse.
func (a *Action) applyExposureDecision(d *ExposureDecision) bool {
	a.Decision = &ActionDecision{Status: StatusFalsePositive, Note: d.Note, DecidedAt: d.DecidedAt, Lapsed: d.Lapsed, Why: d.Why}
	if d.Lapsed {
		return false
	}
	a.urgentBefore, a.Urgent = a.Urgent, false
	return true
}
