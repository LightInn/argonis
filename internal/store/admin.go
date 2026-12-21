package store

import (
	"cmp"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Interfaces d'administration ouvertes sur Internet (services.AdminUIs) : le tableau de bord de
// Coolify, celui de Traefik, Portainer, l'API Docker… Un geste « Fermer à Internet » comme pour
// une base ouverte (ActExpose), urgent et annoncé par une alerte : un conteneur dont le port de
// l'interface est publié sur une adresse ouverte, ou un programme de l'hôte qui l'écoute là
// (report.Listen.Admin). Sur une machine sans adresse publique, « à vérifier », même règle que
// pour les bases (exposition.go). La décision « pas exposée » de la cible le tient.

// adminExposures : les interfaces d'administration ouvertes, ajoutées à open.
func (sn *snapshot) adminExposures(open map[string][]exposure, hostAddrs map[string][]string) {
	for i := range sn.targets {
		t := &sn.targets[i]
		if t.Exposure == ExposureInternal {
			continue
		}
		switch t.Kind {
		case KindContainer:
			if t.State == services.StateRunning {
				open[t.ID] = append(open[t.ID], containerAdmins(t, hostAddrs)...)
			}
		case KindHost:
			open[t.ID] = append(open[t.ID], hostAdmins(t, sn.hostListen[t.ID].admin)...)
		}
	}
}

// containerAdmins : une exposition par interface dont le port du conteneur est publié ouvert.
func containerAdmins(t *TargetSummary, hostAddrs map[string][]string) []exposure {
	var out []exposure
	for _, p := range openPublished(t.PublicPorts) {
		ui, ok := services.AdminOfImage(t.Image, containerPort(p))
		if !ok || (ui.Flag != "" && t.adminOff) {
			continue
		}
		if i := slices.IndexFunc(out, func(e exposure) bool { return e.admin.ID == ui.ID }); i >= 0 {
			out[i].ports = append(out[i].ports, p)
			continue
		}
		out = append(out, exposure{
			key: ActExpose + "|" + t.ID + "|" + ui.ID, t: t, admin: &ui, ports: []string{p},
			check: privateExposure(t.Exposure), addrs: checkAddrs(t, hostAddrs),
		})
	}
	return out
}

// adminServed : la commande du conteneur ouvre l'interface de son image ; dépliée seulement pour
// une image dont l'interface dépend d'une option (Traefik).
func (t *targetRow) adminServed() bool {
	flag := services.AdminFlag(t.Image)
	if t.Kind != KindContainer || flag == "" {
		return true
	}
	command, args := parseStartCmd(t.startCmd)
	ui := services.AdminUI{Flag: flag}
	return ui.Served(command, args)
}

// hostAdmins : une exposition par interface qu'un programme de l'hôte écoute en public.
func hostAdmins(t *TargetSummary, listens []report.AdminListen) []exposure {
	var out []exposure
	for _, l := range listens {
		ui, ok := services.AdminByID(l.UI)
		if !ok {
			continue
		}
		if i := slices.IndexFunc(out, func(e exposure) bool { return e.admin.ID == ui.ID }); i >= 0 {
			out[i].ports = append(out[i].ports, l.Listen)
			continue
		}
		out = append(out, exposure{
			key: ActExpose + "|" + t.ID + "|admin|" + ui.ID, t: t, admin: &ui, ports: []string{l.Listen},
			check: t.Exposure == ExposurePrivate, addrs: t.Addresses,
		})
	}
	return out
}

// adminSurface : ce qu'exposent les interfaces de l'hôte (« docker-api 0.0.0.0:2375 »), pour la
// décision « pas exposée » (surfaceOf).
func adminSurface(admin []report.AdminListen) []string {
	out := make([]string, 0, len(admin))
	for _, l := range admin {
		out = append(out, l.UI+" "+l.Listen)
	}
	return out
}

const noteOpenAdmin = "Une interface d'administration ouverte sur Internet est essayée sans relâche par des robots : mot de passe deviné ou réutilisé, faille connue, installation jamais terminée. Qui y entre pilote tout ce qu'elle pilote. La fermer passe avant ses mises à jour."

// adminSteps : le geste d'une interface d'administration ouverte.
func adminSteps(a *Action, e *exposure) ([]string, string) {
	ui, t := e.admin, e.t
	host := t.Kind == KindHost
	ports := make([]string, 0, len(e.ports))
	for _, p := range e.ports {
		hp := hostPort(p)
		if host {
			hp = services.Port(p)
		}
		if !containsString(ports, hp) {
			ports = append(ports, hp)
		}
	}
	a.Service = &ActionService{Name: ui.ID, Label: ui.Label, Admin: true, Public: !e.check, Reach: reachOf(true, e.check, true), State: t.State, Ports: ports}
	if ui.Critical {
		a.Service.Risks = []ServiceRisk{{Code: services.RiskNoAuth, Label: "sans authentification par défaut", Text: ui.What + ".", Fix: "La fermer à Internet avant toute autre chose.", Basis: relevance.Assumed}}
	}
	kube := t.Deploy != nil && t.Deploy.Runtime == report.RuntimeKube
	seen := "Le conteneur " + t.Name + " (image " + t.Image + ") publie " + strings.Join(e.ports, ", ")
	switch {
	case host:
		seen = ui.Label + " écoute sur " + strings.Join(e.ports, ", ")
	case kube:
		seen = "Le pod " + t.Name + " (image " + t.Image + ") est publié par un Service NodePort ou LoadBalancer, ou un hostPort : " + strings.Join(e.ports, ", ")
	}
	if e.check {
		return checkSteps(a, e, ui.Label+" (interface d'administration)", ports, seen)
	}
	state := "port " + strings.Join(ports, ", ") + " publié"
	if host {
		state = "port " + strings.Join(ports, ", ") + " ouvert"
	}
	if ui.Critical {
		state = "sans authentification, " + state
		a.Priority = max(a.Priority, prioRiskOpen)
	}
	a.Title = "Fermer à Internet l'interface d'administration " + ui.Label + " sur " + t.Name + " (" + state + ")"
	if host {
		return hostAdminSteps(a, ui, seen, ports)
	}
	rules := "Docker ouvre ce port par ses propres règles iptables, avant ufw et firewalld : « ufw deny " + ports[0] + " » ne le ferme pas."
	if kube {
		rules = "kube-proxy ouvre ce port sur chaque nœud par ses propres règles, en amont du pare-feu de l'hôte."
	}
	a.Verify = containerCheck(t, e)
	return []string{
		"Constaté : " + seen + ", une adresse joignable de l'extérieur. C'est " + ui.What + ". " + rules,
		noteOpenAdmin,
		adminCloseStep(t, e, ports),
		"Vérifier ensuite : la commande de vérification ne doit plus montrer que 127.0.0.1, ou rien ; depuis une autre machine, « nc -zv <adresse publique> " + ports[0] + " » doit échouer. Argonis le constate au prochain inventaire : ce geste disparaît.",
	}, ""
}

// hostAdminSteps : une interface servie par un programme de l'hôte.
func hostAdminSteps(a *Action, ui *services.AdminUI, seen string, ports []string) ([]string, string) {
	a.Verify = listenCheck(ports)
	access := " Pour y accéder ensuite : un tunnel SSH (« ssh -L " + ports[0] + ":127.0.0.1:" + ports[0] + " <machine> »), ou le proxy en HTTPS avec une authentification."
	if ui.Critical || ui.ID == services.AdminEtcd { // une API pour des programmes, pas pour un navigateur
		access = ""
	}
	return []string{
		"Constaté : " + seen + ", une adresse joignable de l'extérieur. C'est " + ui.What + ". " +
			"Argonis ne voit pas le pare-feu : s'il filtre déjà ce port, la vérification depuis une autre machine le dira, et la décision « Pas exposée » le dit à Argonis.",
		noteOpenAdmin,
		"La fermer : " + ui.Bind + ", puis redémarrer le service." + access,
		"Si d'autres machines doivent la joindre : n'ouvrir le port qu'à elles par le pare-feu (" + firewallHint(ports) + ").",
		"Vérifier ensuite : la commande de vérification ne doit plus montrer que 127.0.0.1 ou [::1] ; depuis une autre machine, « nc -zv <adresse publique> " + ports[0] + " » doit échouer. Argonis le constate au prochain inventaire : ce geste disparaît.",
	}, ""
}

// coolifyCustom : le fichier que Coolify lit en plus des siens et que ses mises à jour gardent.
const coolifyCustom = "/data/coolify/source/docker-compose.custom.yml"

// adminCloseStep : comment retirer la publication d'une interface en conteneur.
func adminCloseStep(t *TargetSummary, e *exposure, ports []string) string {
	d, ui := t.Deploy, e.admin
	local := "127.0.0.1:" + ports[0] + ":" + containerPort(e.ports[0])
	tunnel := "un tunnel SSH (« ssh -L " + ports[0] + ":127.0.0.1:" + ports[0] + " <machine> »)"
	switch {
	case ui.ID == services.AdminCoolify:
		return coolifyCloseStep(t, tunnel)
	case ui.ID == services.AdminTraefik && (t.Name == "coolify-proxy" || (d != nil && d.Manager == report.ManagerCoolify)):
		return "Dans Coolify : Servers, ce serveur, onglet Proxy : retirer de sa configuration « --api.insecure=true » et la publication « 8080:8080 », enregistrer et redémarrer le proxy. Les applications restent servies sur 80 et 443."
	case d != nil && d.Manager == report.ManagerCoolify:
		return "Dans Coolify : ouvrir la ressource " + nameOr(t.CoolifyName, t.Name) + ", vider « Ports Mappings » et lui donner un domaine : le proxy la sert alors en HTTPS. Redéployer."
	case d != nil && d.Runtime == report.RuntimeKube:
		return "Dans Kubernetes : passer le Service qui la publie (NodePort ou LoadBalancer) en ClusterIP, puis la servir par une Ingress en HTTPS avec une authentification, ou y accéder par « kubectl port-forward »."
	case d != nil && d.Manager == report.ManagerCompose:
		svc := nameOr(d.Service, t.Name)
		where := "Dans le docker-compose.yml du projet " + nameOr(d.ComposeProject, t.Project)
		if d.ComposeDir != "" {
			where += " (" + d.ComposeDir + ")"
		}
		return where + ", service " + svc + " : publier sur l'adresse locale (« " + local + " ») et y accéder par " + tunnel + ", ou retirer « ports: » et la servir par le proxy en HTTPS avec une authentification." + traefikHint(ui) +
			" Puis « " + composeBin(d) + " up -d " + svc + " » dans ce dossier." + composeV1Hint(d, composeBin(d)+" up -d "+svc)
	}
	return "Recréer le conteneur en publiant sur l'adresse locale (« -p " + local + " ») et y accéder par " + tunnel + ", ou sans -p derrière le proxy en HTTPS avec une authentification." + traefikHint(ui)
}

// coolifyCloseStep : fermer le tableau de bord de Coolify, par le fichier que Coolify lit en plus
// des siens. « up -d » prend l'image de LATEST_IMAGE dans .env : une installation ancienne sans
// cette clé passerait à la dernière version.
func coolifyCloseStep(t *TargetSummary, tunnel string) string {
	pin := "Si .env n'a pas de ligne LATEST_IMAGE, y mettre d'abord la version qui tourne (celle de l'image du conteneur coolify) : sans elle, la commande passerait à la dernière version de Coolify."
	if v := imageTag(t.Image); v != "" && v != "latest" {
		pin = "Si .env n'a pas de ligne LATEST_IMAGE, y mettre d'abord « LATEST_IMAGE=" + v + " », la version qui tourne : sans elle, la commande passerait à la dernière version de Coolify."
	}
	return "Coolify : régler d'abord le domaine de l'instance (Settings, « Instance's Domain », en https://…) et vérifier que le tableau de bord répond par ce domaine : retirer le port avant coupe l'accès. " +
		"Puis créer " + coolifyCustom + ", que Coolify lit en plus des siens et que ses mises à jour gardent : « services: coolify: ports: !override [] » ferme les ports 8000, 6001 et 6002 (temps réel, terminal), servis alors par le domaine ; " +
		"pour garder un accès par " + tunnel + ", les lister liés à 127.0.0.1 à la place (« 127.0.0.1:8000:8080 », « 127.0.0.1:6001:6001 », « 127.0.0.1:6002:6002 »). " + pin + " " +
		"Vérifier puis appliquer : « cd /data/coolify/source && docker compose --env-file .env -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.custom.yml config », puis la même avec « up -d --remove-orphans --force-recreate » . " +
		"Si docker-compose.postgres-upgrade.yml existe dans ce dossier, l'ajouter aussi (« -f docker-compose.postgres-upgrade.yml »), comme le fait la mise à jour de Coolify."
}

// imageTag : le tag d'une image (« ghcr.io/coollabsio/coolify:4.0.0-beta.400 » → 4.0.0-beta.400), "" sans tag.
func imageTag(image string) string {
	ref, _, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	_, tag, _ := strings.Cut(ref, ":")
	return tag
}

// traefikHint : le tableau de bord de Traefik se sert sans api.insecure.
func traefikHint(ui *services.AdminUI) string {
	if ui.ID != services.AdminTraefik {
		return ""
	}
	return " Ou retirer --api.insecure=true : le tableau de bord passe alors par un routeur (service api@internal) protégé par un middleware d'authentification."
}

// adminProject : le projet du geste d'une interface (la machine pour un programme de l'hôte).
func adminProject(t *TargetSummary) string {
	if t.Kind == KindHost {
		return t.Node
	}
	return cmp.Or(t.Project, t.CoolifyProject, t.Name)
}
