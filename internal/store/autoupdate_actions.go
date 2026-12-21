package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// États d'un hôte qui installe seul ses correctifs, vus depuis son geste.
const (
	// AutoPending : tous les correctifs du geste sont de la poche de sécurité, parus il y a
	// moins de 48 h, et l'outil n'est pas encore passé depuis : il les installera cette nuit.
	AutoPending = "pending"
	// AutoStalled : l'outil est actif mais ne passe plus (dernier passage il y a plus de 48 h),
	// ou un correctif de sécurité qu'il aurait dû installer attend depuis plus longtemps.
	AutoStalled = "stalled"
)

const (
	autoFresh  = 48 * time.Hour // un correctif plus récent peut attendre le prochain passage
	autoMargin = 12 * time.Hour // apt-daily rafraîchit les listes avant le passage d'unattended-upgrades
)

// ActionAuto : l'outil de mise à jour automatique de l'hôte du geste, et ce qu'il en est.
type ActionAuto struct {
	Tool    string    // report.AutoAPT ou report.AutoDNF
	State   string    // AutoPending ou AutoStalled
	LastRun time.Time // son dernier passage (zéro : inconnu)
}

// hostPV : une faille corrigeable d'un paquet de l'hôte, rangée dans son geste.
type hostPV struct {
	pkg, version, vuln string
	kev                bool
}

// autoUpdateAction revoit le geste d'un hôte qui installe seul ses correctifs de sécurité.
func (s *Store) autoUpdateAction(ctx context.Context, a *Action, x *actAcc, autos map[string]*hostAuto, now time.Time) {
	if a.Kind != ActHost || len(a.Targets) != 1 {
		return
	}
	h := autos[a.Targets[0].ID]
	if h == nil {
		return
	}
	state := h.state(x.hostPVs, s.fixedSeen(ctx, a.Targets[0].ID), now)
	if state == "" {
		return
	}
	a.Auto = &ActionAuto{Tool: h.tool, State: state, LastRun: h.lastRun}
	target := a.Targets[0].Name
	last := "date inconnue"
	if !h.lastRun.IsZero() {
		last = h.lastRun.UTC().Format("02/01/2006 15:04") + " UTC"
	}
	if state == AutoPending {
		a.Urgent = false
		a.Title = "Les correctifs de sécurité " + de(target) + " s'installeront seuls cette nuit"
		a.Steps = append([]string{
			fmt.Sprintf("%s est actif sur %s : ces correctifs de sécurité sont parus il y a moins de 48 h, il les installera à son prochain passage (dernier passage : %s). Rien à faire, sauf pour aller plus vite :", h.tool, target, last),
		}, a.Steps...)
		return
	}
	a.Title = h.tool + " ne passe plus sur " + target
	check := "systemctl status apt-daily-upgrade.timer, puis /var/log/unattended-upgrades/unattended-upgrades.log (paquet retenu, erreur dpkg, disque plein)."
	if h.tool == report.AutoDNF {
		check = "systemctl status dnf-automatic.timer, puis journalctl -u dnf-automatic (erreur de dépôt, conflit, disque plein)."
	}
	a.Steps = append([]string{
		fmt.Sprintf("%s est actif sur %s mais des correctifs de sécurité attendent depuis plus de 48 h (dernier passage : %s) : il ne les installe pas.", h.tool, target, last),
		"Voir pourquoi : " + check,
	}, a.Steps...)
}

// state : AutoPending, AutoStalled ou "" (rien à dire : correctifs hors de la poche de
// sécurité, date d'apparition inconnue, faille exploitée).
func (h *hostAuto) state(pvs []hostPV, seen map[string]time.Time, now time.Time) string {
	if !h.lastRun.IsZero() && now.Sub(h.lastRun) > autoFresh {
		return AutoStalled
	}
	recent := 0
	for _, pv := range pvs {
		t, ok := seen[pv.pkg+"|"+pv.version+"|"+pv.vuln]
		if !h.covers(pv.pkg) || !ok {
			continue
		}
		passed := !h.lastRun.IsZero() && h.lastRun.After(t.Add(autoMargin)) // passé depuis, sans l'installer
		switch {
		case now.Sub(t) > autoFresh || passed:
			return AutoStalled
		case !pv.kev:
			recent++
		}
	}
	if recent > 0 && recent == len(pvs) {
		return AutoPending
	}
	return ""
}

// fixedSeen : pour les paquets de l'hôte, quand Argonis a vu paraître chaque correctif
// (paquet|version|faille → date). Vide en cas d'erreur : rien n'est alors dit du geste.
func (s *Store) fixedSeen(ctx context.Context, targetID string) map[string]time.Time {
	out := map[string]time.Time{}
	_ = s.each(ctx, `SELECT pv.name, pv.version, pv.vuln_id, pv.fixed_seen FROM package_vulns pv
WHERE pv.fixed_seen <> '' AND EXISTS (SELECT 1 FROM packages p JOIN targets t ON t.source = p.source
	WHERE t.id = ? AND p.ecosystem = pv.ecosystem AND p.name = pv.name AND p.version = pv.version)`, func(r *sql.Rows) error {
		var name, version, vuln, at string
		if err := r.Scan(&name, &version, &vuln, &at); err != nil {
			return err
		}
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			out[name+"|"+version+"|"+vuln] = t
		}
		return nil
	}, targetID)
	return out
}
