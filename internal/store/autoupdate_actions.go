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
	// moins de 48 h (Argonis a vu la faille sans correctif, ou elle est publiée depuis moins de
	// 48 h), et l'outil n'est pas encore passé depuis : il les installera cette nuit. Jamais si
	// l'une des failles est exploitée, très probablement exploitable (EPSS ≥ 10 %) ou sur une
	// machine exposée : celles-là n'attendent pas la nuit.
	AutoPending = "pending"
	// AutoStalled : l'outil est actif mais ne passe plus (dernier passage il y a plus de 48 h),
	// ou un correctif de sécurité qu'il aurait dû installer attend depuis plus longtemps.
	AutoStalled = "stalled"
)

const (
	autoFresh  = 48 * time.Hour // un correctif plus récent peut attendre le prochain passage
	autoMargin = 12 * time.Hour // apt-daily rafraîchit les listes avant le passage d'unattended-upgrades
	// autoHotEPSS : au-delà, une faille n'attend pas le passage de l'outil.
	autoHotEPSS = 0.1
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
	published          time.Time // publication de la faille (zéro : inconnue)
	// hot : exploitée, EPSS ≥ 10 % ou machine exposée : le geste garde son urgence.
	hot bool
}

// fixSeen : quand Argonis a vu la faille d'un paquet, puis son correctif.
type fixSeen struct{ first, fixed time.Time }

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
// sécurité, date de parution inconnue, faille qui n'attend pas).
func (h *hostAuto) state(pvs []hostPV, seen map[string]fixSeen, now time.Time) string {
	if !h.lastRun.IsZero() && now.Sub(h.lastRun) > autoFresh {
		return AutoStalled
	}
	recent := 0
	for _, pv := range pvs {
		s, ok := seen[pv.pkg+"|"+pv.version+"|"+pv.vuln]
		if !h.covers(pv.pkg) || !ok {
			continue
		}
		passed := !h.lastRun.IsZero() && h.lastRun.After(s.fixed.Add(autoMargin)) // passé depuis, sans l'installer
		switch {
		case now.Sub(s.fixed) > autoFresh || passed:
			return AutoStalled
		case s.fresh(pv, now) && !pv.hot:
			recent++
		}
	}
	if recent > 0 && recent == len(pvs) {
		return AutoPending
	}
	return ""
}

// fresh : correctif vu par Argonis il y a moins de 48 h, et pas seulement parce qu'Argonis
// vient d'arriver : la faille a été vue sans correctif avant, ou elle est publiée depuis moins
// de 48 h. Sinon (première analyse d'une vieille faille) sa date de parution est inconnue.
func (s fixSeen) fresh(pv hostPV, now time.Time) bool {
	return now.Sub(s.fixed) <= autoFresh &&
		(s.first.Before(s.fixed) || (!pv.published.IsZero() && now.Sub(pv.published) <= autoFresh))
}

// fixedSeen : pour les paquets de l'hôte, quand Argonis a vu chaque faille, puis son
// correctif (paquet|version|faille). Vide en cas d'erreur : rien n'est alors dit du geste.
func (s *Store) fixedSeen(ctx context.Context, targetID string) map[string]fixSeen {
	out := map[string]fixSeen{}
	_ = s.each(ctx, `SELECT pv.name, pv.version, pv.vuln_id, pv.first_seen, pv.fixed_seen FROM package_vulns pv
WHERE pv.fixed_seen <> '' AND EXISTS (SELECT 1 FROM packages p JOIN targets t ON t.source = p.source
	WHERE t.id = ? AND p.ecosystem = pv.ecosystem AND p.name = pv.name AND p.version = pv.version)`, func(r *sql.Rows) error {
		var name, version, vuln, first, at string
		if err := r.Scan(&name, &version, &vuln, &first, &at); err != nil {
			return err
		}
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			f, _ := time.Parse(time.RFC3339, first) // illisible : zéro, pas vu avant
			if f.IsZero() {
				f = t
			}
			out[name+"|"+version+"|"+vuln] = fixSeen{f, t}
		}
		return nil
	}, targetID)
	return out
}
