package store

import (
	"net"
	"strings"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Bases en conteneur ouvertes sur Internet : image postgres, mongo, redis… dont un port est
// publié sur une adresse joignable de l'extérieur. Même geste « Fermer … à Internet » que pour
// une base de l'hôte, un par conteneur ; une faille exploitée sans correctif du conteneur s'y
// range, sans second geste « Réduire l'exposition » pour la même cible.

// containerDBs : les bases en conteneur ouvertes, ajoutées à open ; rend les adresses de chaque
// machine.
func (sn *snapshot) containerDBs(open map[string][]exposure) map[string][]string {
	byName, hostAddrs := map[string]*TargetSummary{}, map[string][]string{}
	for i := range sn.targets {
		switch t := &sn.targets[i]; t.Kind {
		case KindContainer:
			byName[t.Node+"|"+t.Name] = t
		case KindHost:
			hostAddrs[t.Node] = t.Addresses
		}
	}
	for i := range sn.targets {
		t := &sn.targets[i]
		if t.Kind != KindContainer || t.State != services.StateRunning || t.Exposure == ExposureInternal {
			continue
		}
		prod, ok := services.ProductOfImage(t.Image)
		if !ok || !dbCategory(prod.ID) {
			continue
		}
		e := exposure{
			key: ActExpose + "|" + t.ID, t: t, prod: prod, ports: openPublished(t.PublicPorts),
			check: privateExposure(t.Exposure), addrs: checkAddrs(t, hostAddrs),
		}
		// Coolify publie une base par un relais nginx à part, nommé d'après elle (« <uuid>-proxy »).
		if p := byName[t.Node+"|"+t.Name+"-proxy"]; len(e.ports) == 0 && p != nil && p.State == services.StateRunning {
			e.ports, e.relay = openPublished(p.PublicPorts), p.Name
		}
		if len(e.ports) > 0 {
			open[t.ID] = append(open[t.ID], e)
		}
	}
	return hostAddrs
}

// privateExposure : une exposition constatée sans adresse publique (machine ou pod) : à vérifier.
func privateExposure(e string) bool { return e == ExposurePrivate || e == ExposurePrivatePod }

// checkAddrs : les adresses que nomme le geste « Vérifier » d'une base en conteneur : celles des
// nœuds et du répartiteur qui publient un pod, sinon celles de sa machine.
func checkAddrs(t *TargetSummary, hostAddrs map[string][]string) []string {
	if t.Exposure == ExposurePrivatePod {
		return t.Addresses
	}
	return hostAddrs[t.Node]
}

// openPublished : les publications d'un conteneur joignables d'Internet (« 0.0.0.0:5432->5432/tcp »).
func openPublished(ports []string) []string {
	var out []string
	for _, p := range ports {
		hostSide, _, _ := strings.Cut(p, "->")
		i := strings.LastIndex(hostSide, ":")
		if i < 0 || strings.Contains(p, "(Ingress") { // une Ingress ne sert que du HTTP
			continue
		}
		// Même règle que pour une base de l'hôte : toutes les interfaces ou une adresse publique.
		// Une adresse privée (pont Docker, réseau local) n'est pas Internet.
		if services.PublicAddr(net.JoinHostPort(strings.Trim(hostSide[:i], "[]"), "0")) {
			out = append(out, p)
		}
	}
	return out
}

// hostPort : le port côté hôte d'une publication (« 0.0.0.0:15432->5432/tcp » → 15432).
func hostPort(p string) string {
	hostSide, _, _ := strings.Cut(p, "->")
	return hostSide[strings.LastIndex(hostSide, ":")+1:]
}

// containerExposeSteps : le geste d'une base en conteneur.
func containerExposeSteps(a *Action, e *exposure) ([]string, string) {
	t := e.t
	ports := make([]string, 0, len(e.ports))
	for _, p := range e.ports {
		if hp := hostPort(p); !containsString(ports, hp) {
			ports = append(ports, hp)
		}
	}
	a.Service = &ActionService{Name: e.prod.ID, Label: e.prod.Label, Public: !e.check, Reach: reachOf(true, e.check, true), State: t.State, Ports: ports}
	kube := t.Deploy != nil && t.Deploy.Runtime == report.RuntimeKube
	if e.check {
		seen := "Le conteneur " + t.Name + " (image " + t.Image + ") publie " + strings.Join(e.ports, ", ") + " sur toutes les interfaces"
		if kube {
			seen = "Le pod " + t.Name + " (image " + t.Image + ") est publié par un Service NodePort ou LoadBalancer, ou un hostPort : " + strings.Join(e.ports, ", ")
		}
		return checkSteps(a, e, e.prod.Label, ports, seen)
	}
	a.Title = "Fermer " + e.prod.Label + " à Internet sur " + t.Name + " (port " + strings.Join(ports, ", ") + " publié)"
	pub := "Le conteneur " + t.Name + " (image " + t.Image + ") publie " + strings.Join(e.ports, ", ")
	if e.relay != "" {
		pub = "Coolify publie la base " + t.Name + " (image " + t.Image + ") par son relais " + e.relay + " : " + strings.Join(e.ports, ", ")
	}
	rules := "Docker ouvre ce port par ses propres règles iptables, avant ufw et firewalld : le pare-feu de l'hôte ne le filtre pas."
	others := "Si d'autres machines doivent la joindre : publier le port sur l'adresse privée (« 10.0.0.5:" + ports[0] + ":" + containerPort(e.ports[0]) + " »), ou filtrer dans la chaîne DOCKER-USER, la seule que Docker laisse passer avant lui (« sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport " + ports[0] + " --ctdir ORIGINAL ! -s <IP> -j DROP »)."
	if kube {
		pub = "Le pod " + t.Name + " (image " + t.Image + ") est publié par un Service NodePort ou LoadBalancer : " + strings.Join(e.ports, ", ")
		rules = "kube-proxy ouvre ce port sur chaque nœud par ses propres règles, en amont du pare-feu de l'hôte."
		others = "Si d'autres machines doivent la joindre : restreindre le Service à leurs adresses (loadBalancerSourceRanges), ou une NetworkPolicy qui n'admet qu'elles."
	}
	steps := make([]string, 0, 5)
	steps = append(steps,
		"Constaté : "+pub+", une adresse joignable de l'extérieur. "+rules,
		noteOpenDB,
		closeContainerStep(t, e, ports),
		others,
		"Vérifier ensuite : la commande de vérification ne doit plus montrer que 127.0.0.1, ou rien ; depuis une autre machine, « nc -zv <adresse publique> "+ports[0]+" » doit échouer. Argonis le constate au prochain inventaire : ce geste disparaît.")
	a.Verify = containerCheck(t, e)
	return steps, ""
}

// containerPort : le port du conteneur d'une publication (« …->5432/tcp » → 5432).
func containerPort(p string) string {
	_, c, _ := strings.Cut(p, "->")
	c, _, _ = strings.Cut(c, "/")
	c, _, _ = strings.Cut(c, " ")
	return c
}

// closeContainerStep : comment retirer la publication, selon ce qui gère le conteneur.
func closeContainerStep(t *TargetSummary, e *exposure, ports []string) string {
	d := t.Deploy
	switch {
	case e.relay != "" || (d != nil && d.Manager == report.ManagerCoolify):
		return "La fermer dans Coolify : ouvrir la base " + nameOr(t.CoolifyName, t.Name) + ", décocher « Make it publicly available », enregistrer. Les applications du même serveur la joignent par le réseau de Coolify, sans port publié."
	case d != nil && d.Runtime == report.RuntimeKube:
		return "La fermer dans Kubernetes : passer le Service qui la publie (NodePort ou LoadBalancer) en ClusterIP, dans son manifeste ou ses valeurs Helm, puis l'appliquer. Les pods du cluster la joignent par son nom de Service."
	case d != nil && d.Manager == report.ManagerCompose:
		svc := nameOr(d.Service, t.Name)
		where := "Dans le docker-compose.yml du projet " + nameOr(d.ComposeProject, t.Project)
		if d.ComposeDir != "" {
			where += " (" + d.ComposeDir + ")"
		}
		return where + ", service " + svc + " : retirer « ports: » si seuls les autres services du projet la joignent (ils passent par le réseau du projet), sinon publier sur l'adresse locale (« 127.0.0.1:" + ports[0] + ":" + containerPort(e.ports[0]) + " »). Puis « " + composeBin(d) + " up -d " + svc + " » dans ce dossier, qui recrée le conteneur." + composeV1Hint(d, composeBin(d)+" up -d "+svc)
	}
	return "Recréer le conteneur sans -p si seuls d'autres conteneurs la joignent (même réseau Docker), sinon en publiant sur l'adresse locale (« -p 127.0.0.1:" + ports[0] + ":" + containerPort(e.ports[0]) + " »)."
}

// containerCheck : vérifier après coup ce que publie le conteneur.
func containerCheck(t *TargetSummary, e *exposure) string {
	if d := t.Deploy; d != nil && d.Runtime == report.RuntimeKube {
		if d.Namespace != "" {
			return "kubectl -n " + shellWord(d.Namespace) + " get svc -o wide"
		}
		return "kubectl get svc -A -o wide"
	}
	name := t.Name
	if e.relay != "" {
		name = e.relay
	}
	return "docker port " + shellWord(name)
}

func nameOr(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}
