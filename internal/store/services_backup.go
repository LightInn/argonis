package store

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/services"
)

// Les bases sans sauvegarde.
//
// Une base de l'hôte dont aucune sauvegarde n'a été trouvée (services.FindBackups : outil de
// sauvegarde configuré, tâche planifiée, dump récent), et une base de Coolify sans sauvegarde
// planifiée ou dont la dernière réussie est ancienne, ont un geste d'entretien : jamais urgent,
// jamais alerté à part. Ce qu'Argonis ne voit pas d'ici (instantané de l'hébergeur, copie tirée
// par une autre machine) se dit par une décision « sauvegardée ailleurs », qui le fait taire.
// Le geste dit « aucune sauvegarde trouvée », jamais « aucune sauvegarde ».

// ActBackup : base dont aucune sauvegarde n'a été trouvée.
const ActBackup = "backup"

const (
	prioBackup = 35 // entretien : sous « haute »
	// BackupStale : une base de Coolify dont la dernière sauvegarde réussie est plus ancienne a
	// son geste (une sauvegarde qui échoue depuis une semaine n'en est plus une).
	BackupStale = 7 * 24 * time.Hour
	// NoteBackedUpElsewhere : la raison de la décision qui fait taire le geste.
	NoteBackedUpElsewhere = "sauvegardée ailleurs"
)

// backupGap : ce qui manque à une base de Coolify.
type backupGap struct {
	label string // produit (PostgreSQL)
	name  string // ressource Coolify
	b     CoolifyBackup
	now   time.Time
}

// backupActions ajoute un geste par base sans sauvegarde trouvée : bases de l'hôte (services)
// et bases de Coolify (sauvegardes planifiées lues par son API).
func backupActions(acc map[string]*actAcc, sn *snapshot, links map[string]targetLinks, now time.Time) {
	for i := range sn.targets {
		t := &sn.targets[i]
		hs := sn.services[t.ID]
		for j := range hs {
			h := &hs[j]
			if h.Backup == nil || h.Backup.Found || h.State == services.StateStopped {
				continue
			}
			k := ActBackup + "|" + t.ID + "|" + h.Name + "|" + h.Package
			acc[k] = backupAcc(k, t, t.Node, h.Ecosystem, h, nil)
		}
		if g := coolifyGap(t, links[t.ID], now); g != nil {
			k := ActBackup + "|" + t.ID
			acc[k] = backupAcc(k, t, cmp.Or(t.Project, t.CoolifyProject, t.Name), "", nil, g)
		}
	}
}

func backupAcc(k string, t *TargetSummary, project, eco string, h *HostService, g *backupGap) *actAcc {
	x := &actAcc{
		a: Action{
			ID: k, Kind: ActBackup, Project: project, Ecosystem: eco, Deploy: t.Deploy,
			Targets: []ActionTarget{{ID: t.ID, Name: cmp.Or(t.CoolifyName, t.Name), Node: t.Node}},
		},
		vulns: map[string]bool{}, targets: map[string]bool{t.ID: true}, via: map[string]int{}, ecos: map[string]bool{},
		pkgs: map[string]bool{}, managers: map[string]bool{}, svc: h, backup: g,
	}
	if eco != "" {
		x.ecos[eco] = true
	}
	return x
}

// coolifyGap : la base de Coolify de cette cible n'a pas de sauvegarde planifiée active, ou sa
// dernière réussie est ancienne (nil : sauvegardée, ou rien n'en est su).
func coolifyGap(t *TargetSummary, l targetLinks, now time.Time) *backupGap {
	if t.Kind != KindContainer || t.State != services.StateRunning || l.resource.Kind != "database" || l.backup == nil {
		return nil
	}
	prod, ok := services.ProductOfImage(t.Image)
	if !ok || !slices.Contains(services.BackupProducts, prod.ID) {
		return nil // Coolify ne planifie que les sauvegardes de PostgreSQL, MySQL, MariaDB et MongoDB
	}
	b := *l.backup
	if b.Scheduled > 0 && (b.NoRuns || !b.LastSuccess.IsZero() && now.Sub(b.LastSuccess) <= BackupStale) {
		return nil // planifiée : réussie récemment, ou exécutions non rendues (rien n'en est su)
	}
	return &backupGap{label: prod.Label, name: cmp.Or(l.resource.Name, t.CoolifyName, t.Name), b: b, now: now}
}

// backupSteps : titre et étapes ; jamais de commande (une sauvegarde se règle selon le site).
func backupSteps(a *Action, x *actAcc) ([]string, string) {
	a.Priority = max(a.Priority, prioBackup)
	a.Urgent = false
	if g := x.backup; g != nil {
		return coolifyBackupSteps(a, g), ""
	}
	h := x.svc
	if h == nil {
		return nil, ""
	}
	where := ""
	if len(a.Targets) > 0 {
		where = " sur " + a.Targets[0].Name
	}
	name := h.Label
	if h.Branch != "" {
		name += " " + h.Branch
	}
	a.Title = "Sauvegarder " + name + where + " (aucune sauvegarde trouvée)"
	a.Service = &ActionService{
		Name: h.Name, Label: h.Label, Version: h.Version, Branch: h.Branch, Latest: h.Latest, EOL: h.EOL, Ended: h.Ended,
		Vendor: h.Vendor, Public: h.Public, Reach: h.Reach(), State: h.State, Ports: h.Ports(), Unpackaged: h.Package == "", Exe: h.Exe, VersionFrom: h.VersionFrom,
	}
	return []string{
		name + where + " : aucune sauvegarde trouvée (" + backupLooked(h.Name) + "). La programmer, et la copier hors de la machine.",
		noteBackupUnseen,
	}, ""
}

// noteBackupUnseen : ce qu'Argonis ne voit pas, et comment le dire.
const noteBackupUnseen = "Argonis lit la configuration des outils de sauvegarde, les tâches cron et les minuteurs systemd, sans rien exécuter : une sauvegarde faite d'ailleurs (instantané de l'hébergeur, copie tirée par une autre machine) ne se voit pas d'ici. Si c'est le cas, décidez « " + NoteBackedUpElsewhere + " » : le geste se tait."

// backupLooked : ce qui a été cherché pour ce produit.
func backupLooked(name string) string {
	switch name {
	case "postgresql":
		return "ni pgBackRest, wal-g, barman, ni pg_dump planifié, ni dump récent dans /var/backups"
	case svcMariaDB, svcMySQL:
		return "ni mariabackup, xtrabackup, ni mysqldump planifié, ni dump récent dans /var/backups"
	case svcMongoDB:
		return "ni mongodump planifié, ni dump récent dans /var/backups"
	}
	return "ni outil de sauvegarde, ni tâche planifiée"
}

// coolifyBackupSteps : la base de Coolify, sans sauvegarde planifiée ou sans réussite récente.
func coolifyBackupSteps(a *Action, g *backupGap) []string {
	state := coolifyBackupState(g.b, g.now)
	a.Title = "Sauvegarder " + g.label + " " + g.name + " (" + state + ")"
	return []string{
		"Sauvegarde planifiée dans Coolify : " + state + ". La programmer dans la base, onglet Backups (envoi vers un stockage S3 hors de la machine de préférence), puis vérifier qu'une exécution réussit.",
		noteBackupUnseen,
	}
}

// coolifyBackupState : « aucune », « aucune exécution encore », « jamais réussie »,
// « dernière réussie il y a 9 jours ».
func coolifyBackupState(b CoolifyBackup, now time.Time) string {
	switch {
	case b.Scheduled == 0 && b.LastSuccess.IsZero():
		return "aucune"
	case b.LastSuccess.IsZero() && b.Runs == 0:
		return "aucune exécution encore"
	case b.LastSuccess.IsZero():
		return "jamais réussie"
	}
	days := int(now.Sub(b.LastSuccess).Hours() / 24)
	s := "dernière réussie il y a " + strconv.Itoa(days) + " jours"
	if b.Scheduled == 0 {
		s += ", plus aucune planifiée"
	}
	return s
}
