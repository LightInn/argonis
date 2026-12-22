package store

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/shell"
)

// Étapes et commandes selon la façon dont la cible est déployée : Coolify, docker
// compose, Kubernetes (kubectl, Helm, Flux, Argo CD), instance Incus. Le même geste
// (« nouvelle image ») ne se fait pas au même endroit selon l'outil, et un outil GitOps
// remettrait en place une modification faite à la main dans le cluster.

// isKernelSource : paquet source du noyau Linux (le « linux » d'une distribution et ses variantes).
func isKernelSource(pkg string) bool {
	return pkg == "linux" || strings.HasPrefix(pkg, "linux-") && !strings.HasPrefix(pkg, "linux-firmware")
}

// hostSteps : override est la commande de votre outil de déploiement pour cette cible
// (réglage host.update_commands) ; vide, on donne celle du gestionnaire de paquets.
func hostSteps(a *Action, x *actAcc, target, override string) ([]string, string) {
	var steps []string
	cmd := override
	if override != "" {
		steps = []string{"Lancer la procédure de mise à jour de " + target + " avec votre outil de déploiement (voir la commande)."}
	} else {
		var step string
		step, cmd = upgradeOn(a.Deploy, target, upgradeCmd(x.ecos))
		steps = []string{step}
	}
	// Un conteneur LXC ne démarre pas ses paquets du noyau : rien à redémarrer pour eux.
	if (x.pkgs["linux"] || hasPrefixKey(x.pkgs, "linux-image") || x.pkgs["kernel"]) && !a.Deploy.OnHostKernel() {
		steps = append(steps, "Redémarrer si le noyau a été mis à jour.")
	}
	return steps, cmd
}

// upgradeCmd : la mise à jour des paquets selon la distribution ("" si inconnue).
func upgradeCmd(ecos map[string]bool) string {
	switch {
	case hasPrefixKey(ecos, "Alpine"):
		return "apk upgrade --available"
	case hasPrefixKey(ecos, "Debian") || hasPrefixKey(ecos, "Ubuntu"):
		return "apt update && apt upgrade -y"
	case hasPrefixKey(ecos, "Red Hat") || hasPrefixKey(ecos, "Rocky Linux") || hasPrefixKey(ecos, "AlmaLinux") || hasPrefixKey(ecos, "Fedora"):
		return "dnf upgrade -y"
	case hasPrefixKey(ecos, "SUSE") || hasPrefixKey(ecos, "openSUSE"):
		return "zypper update -y"
	}
	return ""
}

// inGuest lance cmd dans une instance ou un conteneur depuis son hôte : « prefix -- sh -c '…' ».
// La commande entière passe entre apostrophes : une apostrophe qu'elle contiendrait (nom de
// paquet lu dans l'invité, commande réglée par l'utilisateur) n'en sort pas, et rien ne
// s'exécute dans le shell de l'hôte.
func inGuest(prefix, cmd string) string {
	return prefix + " -- sh -c '" + strings.ReplaceAll(cmd, "'", `'\''`) + "'"
}

// incusProjectFlag : « --project p » hors du projet Incus par défaut.
// incusDefaultProject : le projet Incus sans --project.
const incusDefaultProject = "default"

func incusProjectFlag(d *report.Deploy) string {
	if d.IncusProject != "" && d.IncusProject != incusDefaultProject {
		return " --project " + shellWord(d.IncusProject)
	}
	return ""
}

// guestOf : la cible est une instance Incus ou un conteneur Proxmox, à piloter depuis son hôte.
func guestOf(d *report.Deploy) bool {
	return d != nil && d.Instance != "" && (d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox)
}

// rebootOn dit comment redémarrer la machine : depuis l'hôte pour une instance Incus ou un
// conteneur Proxmox (un « sudo reboot » lancé là où se lancent les autres commandes du plan
// redémarrerait l'hôte et toutes ses instances), sinon sur la machine elle-même.
func rebootOn(d *report.Deploy, target string) (step, command string) {
	const pause = " (hors heures d'usage : ses services s'interrompent le temps du redémarrage)."
	switch {
	case !guestOf(d):
		return "Redémarrer " + target + pause, "sudo reboot"
	case d.Runtime == report.RuntimeIncusHost:
		return "Instance Incus : la redémarrer depuis l'hôte" + pause, "incus restart" + incusProjectFlag(d) + " " + shellWord(d.Instance)
	}
	return "Conteneur Proxmox : le redémarrer depuis le nœud" + pause, "pct reboot " + shellWord(d.Instance)
}

// servicesOn : redémarrer des unités systemd, depuis l'hôte pour un invité.
func servicesOn(d *report.Deploy, units []string) string {
	words := make([]string, len(units))
	for i, s := range units {
		words[i] = shellWord(s)
	}
	cmd := "systemctl restart " + strings.Join(words, " ")
	switch {
	case !guestOf(d):
		return "sudo " + cmd
	case d.Runtime == report.RuntimeIncusHost:
		return inGuest("incus exec"+incusProjectFlag(d)+" "+shellWord(d.Instance), cmd)
	}
	return inGuest("pct exec "+shellWord(d.Instance), cmd)
}

// upgradeOn dit où lancer la mise à jour : depuis l'hôte Incus pour une instance, sinon sur
// la machine elle-même, avec sudo (sauf apk, lancé en root sur Alpine).
func upgradeOn(d *report.Deploy, target, cmd string) (step, command string) {
	if d != nil && d.Runtime == report.RuntimeIncusHost && d.Instance != "" {
		if cmd != "" {
			// Les noms sont vérifiés à l'ingestion, et protégés ici en plus.
			cmd = inGuest("incus exec"+incusProjectFlag(d)+" "+shellWord(d.Instance), cmd)
		}
		return "Instance Incus : la mettre à jour depuis l'hôte, sans s'y connecter.", cmd
	}
	if d != nil && d.Runtime == report.RuntimeProxmox && d.Instance != "" {
		if cmd != "" {
			cmd = inGuest("pct exec "+shellWord(d.Instance), cmd)
		}
		return "Conteneur Proxmox : le mettre à jour depuis le nœud, sans s'y connecter.", cmd
	}
	if cmd != "" && !strings.HasPrefix(cmd, "apk") {
		cmd = "sudo " + strings.ReplaceAll(cmd, "&& ", "&& sudo ")
	}
	return "Se connecter à " + target + " et mettre à jour les paquets.", cmd
}

func imageSteps(a *Action, x *actAcc) ([]string, string) {
	if a.unnamed {
		return unnamedSteps(len(a.Targets))
	}
	if a.LocalBuild {
		return []string{
			"Image construite localement : aucun registre ne la publie, il n'y a pas de version plus récente à chercher. La reconstruire.",
			"Reconstruire sans cache là où elle est construite (Dockerfile, ligne FROM sur une base à jour), puis recréer les conteneurs qui l'utilisent.",
		}, "docker build --pull --no-cache -t " + shellRef(a.Image+":"+orLatest(a.From)) + " ."
	}
	d := a.Deploy
	if d == nil {
		d = &report.Deploy{}
	}
	if a.Pulled {
		return pulledSteps(a, d)
	}
	chart := strings.HasPrefix(a.Title, "Mettre à jour le chart")
	steps := append([]string{versionStep(a, chart)}, declSteps(a)...)
	more, cmd := deploySteps(a, d, chart, placeNodes(a))
	if each, ok := placesSteps(a, x, func(d *report.Deploy, nodes []string) ([]string, string) { return deploySteps(a, d, chart, nodes) }); ok {
		more, cmd = each, ""
	}
	steps = append(steps, more...)
	if a.SeriesChange && a.To == "" {
		cmd = "" // pas de tag à donner : le changement de série se prépare à part
	}
	if prPending(a) {
		cmd = "" // fusionner la PR d'abord : l'outil de déploiement applique ensuite
	} else if len(a.Declared) > 0 && cmd == "" && !a.appliesBeyond() && slices.ContainsFunc(a.Declared, func(d ActionDecl) bool { return d.PR == nil }) {
		cmd = "argonis bump apply " + a.Declared[0].Repo + " --pr"
	}
	steps = append(steps, noteUpTo)
	return steps, cmd
}

// versionStep : la version plus récente, ou ce qu'Argonis n'a pas pu vérifier.
func versionStep(a *Action, chart bool) string {
	switch {
	case chart && a.ToPrepare():
		return fmt.Sprintf("La dernière version du chart %s, %s (vous avez %s), est une montée majeure : lire ses notes de version et la préparer à part.", a.Package, a.To, verOr(a.From))
	case chart && a.To != "":
		return fmt.Sprintf("Le chart %s a une version plus récente : %s (vous avez %s). Il apporte les images à jour de l'éditeur.", a.Package, a.To, verOr(a.From))
	case chart:
		return "Argonis n'a pas pu vérifier si une version plus récente existe pour le chart " + a.Package + " (vous avez " + verOr(a.From) + ") : regarder les versions publiées par son dépôt avant de monter. Une nouvelle version apporte les images à jour de l'éditeur."
	case a.Floating:
		return floatingStep(a)
	case a.SeriesChange:
		return seriesStep(a)
	case a.To != "" && a.NextSeries != "":
		return fmt.Sprintf("Une version plus récente existe dans votre série : %s (vous avez %s) ; dernière série : %s.", a.To, a.From, a.NextSeries)
	case a.To != "":
		return fmt.Sprintf("Une version plus récente existe : %s (vous avez %s).", a.To, orLatest(a.From))
	case a.From == "" || a.From == floatingTag:
		return "Le tag suit la dernière version : il suffit de retélécharger l'image."
	}
	return "Argonis n'a pas pu vérifier s'il existe une version plus récente de l'image (vous avez " + a.From + ") : regarder les versions publiées avant de monter."
}

// seriesStep : la série en cours n'a rien de plus récent (ou Argonis ne le sait pas), la suite est
// dans une autre série.
func seriesStep(a *Action) string {
	leap := "de série"
	if fv, ok := bump.ParseVersion(a.From); ok {
		if nv, ok := bump.ParseVersion(a.NextSeries); ok && bump.UpdateType(fv, nv) == bump.Major {
			leap = "majeure"
		}
	}
	if a.seriesUpToDate {
		return fmt.Sprintf("Série %s à jour ; la suite est en %s, montée %s : lire ses notes de version et la préparer à part.", a.Series, a.NextSeries, leap)
	}
	return fmt.Sprintf("La dernière version publiée, %s, est dans une autre série que la vôtre (%s, vous avez %s) : montée %s, à préparer à part. Argonis ne sait pas encore s'il existe une version plus récente dans la série %s.",
		a.NextSeries, a.Series, a.From, leap, a.Series)
}

// floatingStep : ce qu'Argonis sait d'une image suivie par un tag flottant, par son condensat.
func floatingStep(a *Action) string {
	tag := orLatest(a.From)
	numbered := ""
	switch {
	case a.NextSeries != "":
		numbered = " Dernière série : " + a.NextSeries + " (changement de série, à préparer à part)."
	case a.Numbered != "":
		numbered = " Dernière version numérotée publiée : " + a.Numbered + "."
	}
	if a.VersionCheck == CheckNewer {
		return "Le tag " + tag + " désigne aujourd'hui, dans le registre, une image plus récente que celle qui tourne : la retélécharger suffit, sans changer de tag." + numbered
	}
	return "Le tag " + tag + " suit la dernière version, mais Argonis n'a pas pu comparer l'image qui tourne à celle du registre (condensat inconnu ou registre injoignable) : la retélécharger pour être sûr d'être à jour." + numbered
}

// deploySteps : où et comment changer la version, selon l'outil qui déploie la cible.
func deploySteps(a *Action, d *report.Deploy, chart bool, nodes []string) (steps []string, cmd string) {
	ref := a.Image // l'image, sans tag (le chart : son nom)
	if chart {
		ref = a.Package
	}
	tag := cmpStr(a.To, a.From)
	manager := managerOf(d)
	if w := kubeWhere(d, nodes, manager); w != "" {
		steps = append(steps, w)
	}
	if d.Owner != "" {
		more, c := ownerSteps(a, d, manager)
		return append(steps, more...), c
	}
	switch manager {
	case report.ManagerCoolify:
		steps = append(steps, "Dans Coolify : changer le tag si besoin, puis « Redeploy » (l'image est retéléchargée).")
	case report.ManagerCompose:
		cmd = composeCmd(d)
		steps = append(steps, "Changer le tag dans le fichier compose si besoin, puis retélécharger et recréer le service."+composeV1Hint(d, cmd))
	case report.ManagerFluxHelm:
		steps = append(steps, fmt.Sprintf("Monter la version dans la HelmRelease %s du dépôt GitOps (spec.chart.spec.version ou values), puis laisser Flux appliquer.", d.Release),
			"Ne pas modifier à la main dans le cluster : Flux remettrait l'ancienne version.")
		cmd = fmt.Sprintf("flux reconcile helmrelease %s -n %s --with-source", shellRef(d.Release), shellRef(d.Namespace))
	case report.ManagerFluxKust:
		steps = append(steps, "Changer la version dans le dépôt GitOps (manifeste, kustomization images: ou values), puis laisser Flux appliquer.",
			"Ne pas modifier à la main dans le cluster : Flux remettrait l'ancienne version.")
		cmd = fmt.Sprintf("flux reconcile kustomization %s --with-source", shellRef(d.Release))
	case report.ManagerArgoCD:
		steps = append(steps, fmt.Sprintf("Changer la version dans le dépôt suivi par l'application Argo CD %s (targetRevision, values ou manifeste), puis synchroniser.", d.Release),
			"Ne pas modifier à la main dans le cluster : Argo CD le signalerait comme dérive et le remettrait.")
		cmd = "argocd app sync " + shellRef(d.Release)
	case report.ManagerHelm:
		step, c := helmSteps(a, d, chart, tag)
		steps, cmd = append(steps, step), c
	case report.ManagerKubectl:
		step, c := kubectlStep(a, d, ref, chart)
		steps, cmd = append(steps, step), c
	default:
		steps = append(steps, "Retélécharger l'image et recréer le conteneur.")
		if !chart && ref != "" {
			cmd = "docker pull " + shellRef(ref+":"+orLatest(tag))
		}
	}
	return steps, cmd
}

// noteDeclared : un dépôt déclare l'image, c'est lui qui fait foi.
const noteDeclared = "Un dépôt déclare cette image : changer le fichier, puis laisser votre outil GitOps l'appliquer (ou appliquer ce fichier). Changer l'image directement dans le cluster ferait diverger la production du dépôt, et la prochaine synchronisation remettrait l'ancienne."

// ownerNames : « Elasticsearch.elasticsearch.k8s.elastic.co/logs » → le genre seul et le nom.
func ownerNames(owner string) (kind, name string) {
	full, name, _ := strings.Cut(owner, "/")
	kind, _, _ = strings.Cut(full, ".")
	return kind, name
}

const fieldVersion = "spec.version"

// ownerFields : le champ qui porte la version, pour les opérateurs connus (par groupe).
var ownerFields = map[string]string{
	"elasticsearch.k8s.elastic.co": fieldVersion, "kibana.k8s.elastic.co": fieldVersion, "apm.k8s.elastic.co": fieldVersion,
	"beat.k8s.elastic.co": fieldVersion, "agent.k8s.elastic.co": fieldVersion, "logstash.k8s.elastic.co": fieldVersion,
	"enterprisesearch.k8s.elastic.co": fieldVersion, "maps.k8s.elastic.co": fieldVersion,
	"postgresql.cnpg.io": "spec.imageName", "kafka.strimzi.io": "spec.kafka.version", "rabbitmq.com": "spec.image",
	"monitoring.coreos.com": fieldVersion, "opensearch.opster.io": "spec.general.version", "mongodbcommunity.mongodb.com": fieldVersion,
}

// ownerSteps : la charge de travail vient d'une ressource qu'un opérateur suit (ECK, CloudNativePG…).
// C'est cette ressource qui se change, là où elle est écrite : l'opérateur annulerait un changement
// de la charge de travail.
func ownerSteps(a *Action, d *report.Deploy, manager string) (steps []string, cmd string) {
	kind, name := ownerNames(d.Owner)
	full, _, _ := strings.Cut(d.Owner, "/")
	_, group, _ := strings.Cut(full, ".")
	field := "sa version ou son image"
	if f := ownerFields[group]; f != "" {
		field = f
	}
	if a.To != "" {
		field += " (" + a.To + ")"
	}
	what := fmt.Sprintf("Posé par un opérateur : %s vient de la ressource %s %s. Changer %s dans cette ressource ; l'opérateur met à jour la charge de travail, et annulerait un changement fait directement sur elle", d.Workload, kind, name, field)
	switch {
	case manager == report.ManagerFluxHelm || manager == report.ManagerFluxKust || manager == report.ManagerArgoCD:
		return []string{what + ". Elle est déployée par " + managerName(manager) + " (" + d.Release + ") : la changer dans le dépôt GitOps, pas dans le cluster."}, ""
	case manager == report.ManagerHelm:
		return []string{what + ". Elle est déployée par la release Helm " + d.Release + " : la changer dans ses values."}, ""
	case len(a.Declared) > 0:
		return []string{what + ".", noteDeclared}, ""
	}
	return []string{what + ". Si un dépôt la déclare, c'est là qu'elle se change."},
		"kubectl -n " + shellRef(d.Namespace) + " edit " + shellRef(strings.ToLower(full)) + " " + shellRef(name)
}

// managerOf : l'outil qui déploie la cible ; un pod d'un secondaire ancien n'en note aucun.
func managerOf(d *report.Deploy) string {
	if d.Manager == "" && d.Runtime == report.RuntimeKube {
		return report.ManagerKubectl
	}
	return d.Manager
}

// managerName : l'outil GitOps, tel qu'il se nomme.
func managerName(manager string) string {
	if manager == report.ManagerArgoCD {
		return "Argo CD"
	}
	return "Flux"
}

// kubectlStep : un manifeste appliqué à la main ; sans commande si un dépôt le déclare. Un tag vide reste vide (protégé,
// il deviendrait « ” »). Tag numéroté sans version suivante connue : redémarrer ne changerait
// rien, la commande laisse le tag à écrire.
func kubectlStep(a *Action, d *report.Deploy, ref string, chart bool) (step, cmd string) {
	if len(a.Declared) > 0 {
		return noteDeclared, ""
	}
	to := shellRefOr(a.To)
	if to == "" && !chart && a.From != "" && !a.Floating && !IsFloatingTag(a.From) {
		to = "<nouveau tag>"
	}
	return "Manifeste appliqué à la main : changer l'image de la charge de travail, ou la redémarrer si le tag est flottant.",
		kubectlImageCmd(d, shellRef(ref), to, shellRefOr(a.From))
}

// helmSteps : une release Helm installée à la main, mise à jour en gardant ses valeurs.
func helmSteps(a *Action, d *report.Deploy, chart bool, tag string) (step, cmd string) {
	if d.HelmChart != "" {
		return helmChartStep(a, d, chart)
	}
	if !chart {
		// Le chart de la release est connu par son label : le remettre à la même version,
		// seule la valeur de l'image change. La clé image.tag est la convention des charts ;
		// « helm get values » montre la vraie si le chart en a une autre.
		ref, ver, of := "<chart>", "", ""
		if d.Chart != "" {
			ref, of = "<dépôt>/"+shellRef(d.Chart), " (chart "+d.Chart+")"
			if d.ChartVersion != "" {
				of, ver = " (chart "+d.Chart+" "+d.ChartVersion+")", " --version "+shellRef(d.ChartVersion)
			}
		}
		return fmt.Sprintf("Image fixée dans les values de la release Helm %s%s : changer la valeur image.tag (vérifier la clé avec « helm get values %s -n %s »), sans changer de version de chart, puis mettre à jour la release.", d.Release, of, shellRef(d.Release), shellRef(d.Namespace)),
			fmt.Sprintf("helm upgrade %s %s -n %s --reuse-values%s --set image.tag=%s", shellRef(d.Release), ref, shellRef(d.Namespace), ver, shellRef(tag))
	}
	v := ""
	if a.To != "" {
		v = " --version " + shellRef(a.To)
	}
	return "Release Helm installée à la main : la mettre à jour en gardant ses valeurs.",
		fmt.Sprintf("helm repo update && helm upgrade %s <dépôt>/%s -n %s --reuse-values%s", shellRef(cmpStr(d.Release, a.Package)), shellRef(a.Package), shellRef(d.Namespace), v)
}

// helmChartStep : une release posée par un objet HelmChart de k3s. Un helm upgrade serait défait
// au prochain passage du contrôleur : c'est l'objet qui se change (sa version de chart, ou la
// valeur de l'image dans valuesContent). La commande ne fait que le montrer et l'ouvrir.
func helmChartStep(a *Action, d *report.Deploy, chart bool) (step, cmd string) {
	ns, name, _ := strings.Cut(d.HelmChart, "/")
	what := "la valeur de l'image dans spec.valuesContent (clé image.tag pour la plupart des charts)"
	if chart {
		what = "la version du chart, spec.version"
		if a.To != "" {
			what += " (" + a.To + ")"
		}
		what += ", ou spec.chartContent si le chart y est joint"
	}
	return "Release " + d.Release + " posée par l'objet HelmChart " + d.HelmChart + " (contrôleur Helm de k3s) : un helm upgrade serait défait au prochain passage du contrôleur. " +
			"Changer " + what + " dans l'objet, et le contrôleur réinstalle la release (Job helm-install-" + name + "). " +
			"Si l'objet vient d'un fichier du dossier /var/lib/rancher/k3s/server/manifests d'un serveur, changer ce fichier : k3s le réapplique et remettrait l'objet.",
		"kubectl -n " + shellRef(ns) + " get helmchart " + shellRef(name) + " -o yaml\nkubectl -n " + shellRef(ns) + " edit helmchart " + shellRef(name)
}

// declSteps : où la version est écrite dans vos dépôts, la demande de fusion à faire (celle de
// Renovate) ou, à défaut, la demande que « argonis bump apply » ouvre.
func declSteps(a *Action) []string {
	if len(a.Declared) == 0 {
		return nil // sans dépôt connecté, la page le dit une fois (ActionPlan.NoRepo)
	}
	var out []string
	if a.DeclAmbiguous {
		out = append(out, "Plusieurs déclarations possibles : rien ne permet de savoir laquelle déploie cette cible. Vérifiez, ou ajoutez une règle de rattachement (réglages, « Rattachement dépôts → cibles »).")
	}
	var where []string
	repo := ""
	for i, d := range a.Declared {
		if i == 3 {
			where = append(where, fmt.Sprintf("et %d %s", len(a.Declared)-3, pluralFr(len(a.Declared)-3, "autre", "autres")))
			break
		}
		if d.PR == nil {
			where = append(where, fmt.Sprintf("%s : %s ligne %d (%s → %s)", d.Repo, d.File, d.Line, d.Current, d.Latest))
			if repo == "" {
				repo = d.Repo
			}
			continue
		}
		out = append(out, prSteps(a, d)...)
	}
	switch {
	case len(where) > 0 && a.appliesBeyond():
		out = append(out, "Écrit dans vos dépôts : "+strings.Join(where, " ; ")+". C'est là que la version se change ; l'outil de déploiement fait le reste. « argonis bump apply » n'est pas proposé ici : il écrirait la dernière version, toutes séries confondues.")
	case len(where) > 0:
		out = append(out, "Écrit dans vos dépôts : "+strings.Join(where, " ; ")+".",
			"« argonis bump apply "+repo+" --pr » réécrit ces lignes et ouvre la demande de fusion ; l'outil de déploiement fait le reste.")
	}
	return out
}

// prSteps : ce qu'il y a à faire d'une demande de fusion, selon son état.
func prSteps(a *Action, d ActionDecl) []string {
	pr := d.PR
	name := cmpStr(d.Name, "version")
	if pr.State == prMerged {
		return []string{fmt.Sprintf("PR #%d fusionnée, en attente du déploiement par %s (%s %s → %s).", pr.Number, deployerName(a), name, d.Current, pr.To)}
	}
	out := []string{fmt.Sprintf("Fusionner la PR #%d : %s %s → %s (%#q ligne %d).", pr.Number, name, d.Current, pr.To, d.File, d.Line)}
	if pr.Prepare {
		what := "un changement de série"
		if pr.Leap == bump.Major {
			what = "une montée majeure"
		}
		out[0] = fmt.Sprintf("La PR #%d est %s (%s %s → %s, %#q ligne %d) : à préparer, pas à fusionner d'un clic, même avec un CI vert. Lire les notes de version, sauvegarder les données, vérifier les clients et essayer hors production.", pr.Number, what, name, d.Current, pr.To, d.File, d.Line)
	}
	out = append(out, prState(pr)...)
	if lv, ok := bump.ParseVersion(d.Latest); ok {
		if tv, ok := bump.ParseVersion(pr.To); ok && bump.Compare(tv, lv) < 0 {
			out = append(out, fmt.Sprintf("Cette PR ne monte que vers %[2]s : une version plus récente existe (%[1]s).", d.Latest, pr.To))
		}
	}
	var others []string
	for _, p := range d.PRs {
		if p.Number != pr.Number && p.State != prMerged {
			others = append(others, fmt.Sprintf("#%d (→ %s)", p.Number, p.To))
		}
	}
	if len(others) > 0 {
		out = append(out, "D'autres PR touchent cette ligne : "+strings.Join(others, ", ")+".")
	}
	return out
}

// prState : ce qui empêche encore de fusionner (brouillon, conflit, CI).
func prState(pr *ActionPR) []string {
	var out []string
	switch pr.State {
	case "draft":
		out = append(out, "La PR est en brouillon : la passer en « prête à relire » avant de la fusionner.")
	case "conflict":
		out = append(out, "La PR est en conflit avec la branche principale : demander à Renovate de la rebaser (case à cocher dans la PR), puis la fusionner.")
	}
	switch pr.CI {
	case "failure":
		out = append(out, "La CI de la PR est en échec : corriger avant de fusionner.")
	case "pending":
		out = append(out, "La CI de la PR est encore en cours.")
	}
	return out
}

func deployerName(a *Action) string {
	if d := a.Deploy; d != nil {
		switch d.Manager {
		case report.ManagerFluxHelm, report.ManagerFluxKust:
			return "Flux"
		case report.ManagerArgoCD:
			return "Argo CD"
		}
	}
	return "l'outil de déploiement"
}

// prPending : une PR attend d'être fusionnée (ou corrigée) : la commande n'a pas de sens avant.
func prPending(a *Action) bool {
	return slices.ContainsFunc(a.Declared, func(d ActionDecl) bool { return d.PR != nil && d.PR.State != prMerged })
}

// redeploySteps : après reconstruction ou mise à jour d'une dépendance, publier puis
// redéployer, selon l'outil.
func redeploySteps(a *Action, x *actAcc) []string {
	d := a.Deploy
	if d == nil {
		return append([]string{"Reconstruire, puis redéployer."}, declSteps(a)...)
	}
	out := redeployOn(d, placeNodes(a), len(a.Declared) > 0)
	if each, ok := placesSteps(a, x, func(d *report.Deploy, nodes []string) ([]string, string) {
		return redeployOn(d, nodes, len(a.Declared) > 0), ""
	}); ok {
		out = each
	}
	if steps := declSteps(a); len(steps) > 0 {
		out = append(out, steps...)
	}
	return out
}

// redeployOn : publier puis redéployer une cible, selon l'outil qui la déploie ; declared : un dépôt
// déclare son image.
func redeployOn(d *report.Deploy, nodes []string, declared bool) []string {
	var out []string
	manager := managerOf(d)
	if w := kubeWhere(d, nodes, manager); w != "" {
		out = append(out, w)
	}
	if d.Owner != "" {
		more, _ := ownerSteps(&Action{}, d, manager)
		return append(append(out, "Publier la nouvelle image sur votre registre."), more...)
	}
	switch manager {
	case report.ManagerCoolify:
		out = append(out, "Dans Coolify : « Redeploy » (cocher la reconstruction sans cache pour les paquets de l'image de base).")
	case report.ManagerCompose:
		dc, svc := composeBin(d), shellRef(d.Service)
		out = append(out, "Reconstruire et relancer le service : "+dc+" build --pull "+svc+" && "+dc+" up -d "+svc+"."+composeV1Hint(d, dc+" build --pull "+svc+" && "+dc+" up -d "+svc))
	case report.ManagerFluxHelm, report.ManagerFluxKust, report.ManagerArgoCD:
		out = append(out, "Publier la nouvelle image sur votre registre (Harbor…), puis monter son tag dans le dépôt GitOps : l'outil de déploiement l'appliquera.")
	case report.ManagerHelm:
		if d.HelmChart != "" {
			ns, name, _ := strings.Cut(d.HelmChart, "/")
			out = append(out, "Publier la nouvelle image sur votre registre, puis changer son tag dans spec.valuesContent de l'objet HelmChart "+d.HelmChart+" (kubectl -n "+
				shellRef(ns)+" edit helmchart "+shellRef(name)+") : un helm upgrade serait défait par le contrôleur Helm de k3s.")
			break
		}
		out = append(out, fmt.Sprintf("Publier la nouvelle image sur votre registre, puis : helm upgrade %s <chart> -n %s --reuse-values --set image.tag=<nouveau tag>.", shellRef(d.Release), shellRef(d.Namespace)))
	case report.ManagerKubectl:
		if declared {
			out = append(out, "Publier la nouvelle image sur votre registre.", noteDeclared)
			break
		}
		out = append(out, "Publier la nouvelle image sur votre registre, puis : "+kubectlImageCmd(d, "<image>", "<nouveau tag>", "")+".")
	default:
		out = append(out, "Reconstruire l'image, puis recréer le conteneur.")
	}
	return out
}

// composeBin : « docker-compose » pour un conteneur lancé par Compose v1 (le paquet
// docker-compose de Debian 12, sans « docker compose »), « docker compose » sinon.
func composeBin(d *report.Deploy) string {
	if strings.HasPrefix(d.ComposeVersion, "1.") {
		return "docker-compose"
	}
	return "docker compose"
}

// composeV1Hint : version de Compose inconnue (conteneur d'un secondaire plus ancien) : la
// forme v1 de la commande, à dire à côté. "" quand la version est connue.
func composeV1Hint(d *report.Deploy, cmd string) string {
	if d.ComposeVersion != "" || cmd == "" {
		return ""
	}
	return " Avec l'ancien Compose v1 (docker-compose, avec un tiret) : " + strings.ReplaceAll(cmd, "docker compose ", "docker-compose ") + "."
}

func composeCmd(d *report.Deploy) string {
	dc := composeBin(d)
	cmd := dc + " pull " + shellRef(d.Service) + " && " + dc + " up -d " + shellRef(d.Service)
	if d.ComposeDir != "" {
		cmd = "cd " + shellRef(d.ComposeDir) + " && " + cmd
	}
	return strings.ReplaceAll(cmd, "  ", " ")
}

// kubeWhere : où le geste s'applique dans Kubernetes — cluster, espace de noms, charge de
// travail, conteneur, nœuds —, pour ne pas le faire dans le mauvais cluster. "" hors Kubernetes.
func kubeWhere(d *report.Deploy, nodes []string, manager string) string {
	if d.Runtime != report.RuntimeKube || d.Workload == "" {
		return ""
	}
	where := d.Workload
	if d.Container != "" {
		where += ", conteneur " + d.Container
	}
	if d.Namespace != "" {
		where += ", espace de noms " + d.Namespace
	}
	if d.Cluster != "" {
		where += ", cluster " + d.Cluster
	}
	if len(nodes) > 1 {
		where += fmt.Sprintf(" (réplicas sur %d nœuds : %s)", len(nodes), strings.Join(nodes, ", "))
	}
	where = "Où : " + where + "."
	if manager == report.ManagerHelm || manager == report.ManagerKubectl {
		where += " Vérifiez que kubectl et helm visent ce cluster (kubectl config current-context) avant de lancer la commande."
	}
	return where
}

func cmpSlice(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

// kubectlImageCmd : changer l'image d'une charge de travail, ou la redémarrer pour
// retélécharger un tag flottant. Un Job ou un CronJob ne se redémarre pas : un tag flottant
// est retéléchargé à sa prochaine exécution (imagePullPolicy: Always).
func kubectlImageCmd(d *report.Deploy, image, to, from string) string {
	w := strings.ToLower(d.Workload)
	if w == "" || strings.HasPrefix(w, "pod/") {
		return ""
	}
	if (to == "" || to == from) && (strings.HasPrefix(w, "job/") || strings.HasPrefix(w, "cronjob/")) {
		return ""
	}
	w = shellRef(w)
	ns := ""
	if d.Namespace != "" {
		ns = " -n " + shellRef(d.Namespace)
	}
	if to == "" || to == from {
		return "kubectl" + ns + " rollout restart " + w
	}
	ctr := "<conteneur>"
	if d.Container != "" {
		ctr = shellRef(d.Container)
	}
	return fmt.Sprintf("kubectl%s set image %s %s=%s:%s", ns, w, ctr, image, to)
}

// shellRef : une référence (image, tag, nom d'objet, chemin) sûre dans une commande à copier :
// telle quelle si elle n'a que des caractères de référence (« ghcr.io/x/y:1 », que shellWord,
// fait pour les noms de paquets, mettrait entre apostrophes), sinon protégée par shellWord. Ces
// noms viennent des cibles, donc d'un secondaire qui peut mentir.
func shellRef(s string) string {
	if s != "" && strings.Trim(s, refChars) == "" && strings.Trim(s[:1], "-") != "" {
		return s
	}
	return shellWord(s)
}

// shellRefOr : shellRef, mais "" reste "".
func shellRefOr(s string) string {
	if s == "" {
		return ""
	}
	return shellRef(s)
}

const refChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/:@+-="

func verOr(s string) string { return cmpStr(s, "version inconnue") }

func cmpStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// guestExec : le début de commande qui atteint l'invité depuis son hôte (« incus exec web1 »,
// « pct exec 101 »), vide pour une machine qui se pilote elle-même.
//
// Un nom que le shell interpréterait (Incus et Proxmox n'en acceptent pas) devient un gabarit, jamais
// une valeur entre apostrophes : la commande se colle aussi dans fish, qui ne les lit pas comme sh.
func guestExec(d *report.Deploy) string {
	if !guestOf(d) {
		return ""
	}
	name := plainOr(d.Instance, "<instance exacte>")
	if d.Runtime == report.RuntimeProxmox {
		return "pct exec " + name
	}
	on := "incus exec"
	if d.IncusProject != "" && d.IncusProject != incusDefaultProject {
		on += " --project " + plainOr(d.IncusProject, "<projet exact>")
	}
	return on + " " + name
}

// plainOr : s s'il s'écrit tel quel dans tout shell (shell.Plain), sinon le gabarit ph.
func plainOr(s, ph string) string {
	if shell.Plain(s) {
		return s
	}
	return ph
}

// GuestExec rend, pour chaque machine qui est un invité piloté depuis son hôte (instance Incus,
// conteneur Proxmox), le début de commande qui l'atteint : les remèdes d'un signal d'intrusion
// s'y lancent, jamais sur l'hôte.
func (s *Store) GuestExec(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node, deploy FROM targets WHERE kind = ? AND present = 1 AND deploy <> ''`, KindHost)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var node, deploy string
		if err := rows.Scan(&node, &deploy); err != nil {
			return nil, err
		}
		if on := guestExec(parseDeploy(deploy)); on != "" {
			out[node] = on
		}
	}
	return out, rows.Err()
}

// appliesBeyond : « argonis bump apply » changerait une ligne de série : il écrit la dernière
// version connue, pas celle que le geste propose.
func (a *Action) appliesBeyond() bool {
	return slices.ContainsFunc(a.Declared, func(d ActionDecl) bool { return d.beyond != "" })
}
