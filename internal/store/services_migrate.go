package store

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/services"
)

// Migration d'un service vers une branche maintenue : la sauvegarde, puis le chemin de montée
// que l'éditeur impose, relevé dans sa documentation (décembre 2026) :
//   - Elasticsearch : une version majeure à la fois, depuis la dernière de la précédente (7.17
//     avant la 8, 8.19 avant la 9) ; la 9 ne lit pas les index créés avant la 8.
//   - OpenSearch : une version majeure à la fois (1 → 2 → 3), 2.19 au moins avant la 3 ; la 3
//     ne lit que les index créés en 2.x.
//   - MongoDB : une série à la fois (5.0 → 6.0 → 7.0 → 8.0), featureCompatibilityVersion à chaque
//     étape.
//   - MySQL : une série LTS ne se saute pas (5.7 → 8.0 → 8.4) ; depuis la 8.0.16, le serveur met
//     lui-même ses tables à niveau (mysql_upgrade est déprécié).
//   - MariaDB : d'une branche à n'importe quelle plus récente, puis mariadb-upgrade.
//   - PostgreSQL : pg_upgrade passe directement d'une branche à l'autre (depuis la 9.2).

// upgradeStops : les étapes obligatoires d'un produit, dans l'ordre.
var upgradeStops = map[string][]string{
	svcElastic:    {"5.6", "6.8", "7.17", "8.19"},
	svcOpenSearch: {"1.3", "2.19"},
	svcMongoDB:    {"3.6", "4.0", "4.2", "4.4", "5.0", "6.0", "7.0", "8.0"},
	svcMySQL:      {"5.6", "5.7", "8.0", "8.4"},
}

// upgradePath : les versions par lesquelles passer, dans l'ordre, après from et jusqu'à to
// compris (nil : branche visée inconnue).
func upgradePath(stops []string, from, to string) []string {
	if _, ok := bump.ParseVersion(from); !ok || to == "" || !newerVersion(to, from) {
		return nil // newerVersion tient pour plus récent tout ce qui ne se lit pas
	}
	var out []string
	for _, s := range stops {
		if newerVersion(s, from) && !newerVersion(s, to) {
			out = append(out, s)
		}
	}
	if len(out) == 0 || out[len(out)-1] != to {
		out = append(out, to)
	}
	return out
}

// ofLabel : « de PostgreSQL », « d'Elasticsearch » (élision devant une voyelle).
func ofLabel(label string) string {
	if r, _ := utf8.DecodeRuneInString(label); strings.ContainsRune("AEIOUYaeiouyÉéÈè", r) {
		return "d'" + label
	}
	return "de " + label
}

// migrateStep : comment passer à une branche maintenue (h.Next : la plus récente).
func migrateStep(h *HostService) string {
	to := "une branche maintenue"
	if h.Next != "" {
		to = "la branche " + h.Next + " (la plus récente maintenue)"
	}
	switch h.Name {
	case svcPostgreSQL:
		return "Installer " + to + " à côté de l'actuelle, puis y migrer les données d'un coup, sans branche intermédiaire (pg_upgradecluster sur Debian et Ubuntu, pg_upgrade ailleurs), et vérifier les applications avant de supprimer l'ancienne."
	case svcMongoDB:
		path := ", jusqu'à " + to
		if p := upgradePath(upgradeStops[svcMongoDB], h.Branch, h.Next); len(p) > 0 {
			path = " (" + strings.Join(append([]string{h.Branch}, p...), " → ") + ")"
		}
		return "Monter une série à la fois, sans en sauter" + path + ", en suivant la procédure de MongoDB : à chaque étape, régler featureCompatibilityVersion sur la série atteinte avant de passer à la suivante."
	case svcMySQL:
		path := to
		if p := upgradePath(upgradeStops[svcMySQL], h.Branch, h.Next); len(p) > 1 {
			path = strings.Join(append([]string{h.Branch}, p...), " → ") + ", en installant chaque série à son tour (une série LTS ne se saute pas)"
		}
		return "Passer à " + path + " ; depuis la 8.0.16, le serveur met lui-même ses tables à niveau (mysql_upgrade n'est plus à lancer). Vérifier ensuite les applications."
	case svcMariaDB:
		return "Installer " + to + " (MariaDB peut sauter des branches ; avec des paquets RPM, changer de branche n'est pas une simple mise à jour : suivre la procédure de MariaDB), puis lancer mariadb-upgrade et vérifier les applications."
	case svcElastic:
		return "Monter une version majeure à la fois, sans en sauter : " + majorPath(h, upgradeStops[svcElastic], to) +
			". Avant chaque saut, l'assistant de mise à niveau de Kibana (Upgrade Assistant), ou sans Kibana GET _migration/deprecations, liste ce qui bloque" + legacyIndices(h, 9, "8") +
			". Suivre la procédure d'Elastic, nœud par nœud."
	case svcOpenSearch:
		return "Monter une version majeure à la fois, sans en sauter (2.19 au moins avant la 3) : " + majorPath(h, upgradeStops[svcOpenSearch], to) +
			legacyIndices(h, 3, "2") + ". Suivre la procédure d'OpenSearch, nœud par nœud."
	}
	return "Passer à " + to + " en suivant la procédure de l'éditeur, puis vérifier les applications."
}

// majorPath : « la dernière 7.17, puis la dernière 8.19, puis la branche 9 (la plus récente
// maintenue) », ou to seul quand la branche visée est inconnue.
func majorPath(h *HostService, stops []string, to string) string {
	p := upgradePath(stops, h.Version, h.Next)
	if len(p) == 0 {
		return to
	}
	parts := make([]string, len(p))
	for i, v := range p {
		parts[i] = "la dernière " + v
	}
	parts[len(p)-1] = to
	return strings.Join(parts, ", puis ")
}

// legacyIndices : la consigne sur les index anciens quand la montée atteint la version majeure
// from, qui ne lit que les index créés depuis la version made.
func legacyIndices(h *HostService, from int, made string) string {
	major, _, _ := strings.Cut(h.Next, ".")
	if n, err := strconv.Atoi(major); err != nil || n < from {
		return ""
	}
	return " ; avant la " + strconv.Itoa(from) + ", réindexer (ou passer en lecture seule, pour Elasticsearch) les index créés avant la " + made
}

// backupStep : la sauvegarde à faire avant la migration ; cmd est la commande du geste quand il
// y en a une sûre.
func backupStep(h *HostService, cmd string) string {
	tool := dumpTool(h.Name)
	if cmd != "" {
		return "Commencer par la sauvegarde complète" + tool + " : c'est la commande. La garder hors de la machine."
	}
	switch h.Name {
	case svcElastic, svcOpenSearch:
		conf := "/etc/" + h.Name
		return "Commencer par un instantané (snapshot) : copier le dossier des données n'en est pas un. Déclarer un dossier de sauvegarde dans path.repo (" +
			conf + "/" + h.Name + ".yml, puis redémarrer le nœud), l'enregistrer (PUT _snapshot/sauvegarde avec {\"type\": \"fs\", \"settings\": {\"location\": \"<ce dossier>\"}}), puis prendre l'instantané (PUT _snapshot/sauvegarde/avant-migration?wait_for_completion=true). " +
			"Le garder hors de la machine, avec la configuration (" + conf + ") que l'instantané ne contient pas."
	}
	return "Commencer par une sauvegarde complète" + tool + ", et la garder hors de la machine."
}

// verifyStep : l'étape de vérification après la migration.
func verifyStep(h *HostService) string {
	s := "Vérifier ensuite la version qui tourne (commande de vérification) : Argonis la constate au prochain inventaire."
	if (h.Name == svcElastic || h.Name == svcOpenSearch) && !searchOpen(h) {
		s += " Si HTTP n'est pas en TLS (une 8 montée depuis une 7 qui ne l'avait pas, par exemple), la même commande en http:// au lieu de https://."
	}
	return s
}

// dumpTool : l'outil de sauvegarde complète d'un produit, entre parenthèses ("" : aucun).
func dumpTool(name string) string {
	switch name {
	case svcPostgreSQL:
		return " (pg_dumpall)"
	case svcMongoDB:
		return " (mongodump)"
	case svcMySQL:
		return " (mysqldump)"
	case svcMariaDB:
		return " (mysqldump ou mariadb-dump)"
	case svcRedis, svcValkey:
		return " (" + name + "-cli --rdb)"
	}
	return ""
}

// searchVersionCheck : la version qui tourne d'Elasticsearch ou d'OpenSearch, par son API
// (GET /, version.number) : le binaire n'est pas dans le PATH d'un paquet et ne se lance pas en
// root. Sans authentification constatée, une requête simple ; sinon avec l'utilisateur
// d'administration, en HTTPS (sans certificat vérifié : c'est la machine elle-même).
func searchVersionCheck(h *HostService) string {
	addr := searchAddr(h)
	grep := " | grep '\"number\"'"
	if searchOpen(h) {
		return "curl -s http://" + addr + "/" + grep
	}
	user := "elastic"
	if h.Name == svcOpenSearch {
		user = "admin"
	}
	return "curl -sk -u " + user + " https://" + addr + "/" + grep
}

// searchOpen : aucune authentification constatée dans la configuration.
func searchOpen(h *HostService) bool {
	return slices.ContainsFunc(h.Risks(), func(r ServiceRisk) bool { return r.Code == services.RiskNoAuth })
}

// searchAddr : l'adresse HTTP d'Elasticsearch ou d'OpenSearch vue de la machine (« 127.0.0.1:9200 »).
// Le port 9200 s'il est écouté, sinon le premier qui n'est pas celui du transport (9300) ; Listen
// est trié comme des chaînes, le transport peut venir en premier. Une adresse précise (réseau
// local) est visée telle quelle : HTTP n'y répond pas forcément en boucle locale.
func searchAddr(h *HostService) string {
	pick := ""
	for _, l := range h.Listen {
		p := services.Port(l)
		if p == "9200" {
			pick = l
			break
		}
		if pick == "" && p != "" && p != "9300" {
			pick = l
		}
	}
	host, port, err := net.SplitHostPort(pick)
	if err != nil {
		return "127.0.0.1:9200"
	}
	if a, err := netip.ParseAddr(host); err != nil || a.IsUnspecified() || a.Unmap().IsLoopback() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
