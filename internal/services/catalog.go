// Package services reconnaît les services installés directement sur une machine (bases de
// données, serveurs web, caches…) : à partir de ses paquets, de ses processus et de ses
// sockets en écoute. Il dit quelle version est installée, si le service tourne, sur quelles
// adresses il écoute, donc s'il est joignable de l'extérieur.
//
// Le paquet ne dépend que de la bibliothèque standard et du format d'échange : un secondaire
// fait la même détection que le principal et l'envoie dans son rapport.
package services

import (
	"regexp"
	"strconv"
	"strings"
)

// Identifiants des produits dont le code a besoin (les autres ne sont écrits qu'au catalogue).
const (
	idPostgreSQL = "postgresql"
	idNginx      = "nginx"
	idHAProxy    = "haproxy"
	idMariaDB    = "mariadb"
	idMySQL      = "mysql"
	idMongoDB    = "mongodb"
	idRedis      = "redis"
	idValkey     = "valkey"
	idMemcached  = "memcached"
	idElastic    = "elasticsearch"
	idOpenSearch = "opensearch"
	exeMysqld    = "mysqld"
	// exeJava : le nom de processus des serveurs écrits en Java (Elasticsearch, OpenSearch),
	// reconnus par leur classe principale (Product.JavaMain).
	exeJava = "java"
	// IDK3s : k3s, le nœud Kubernetes lui-même. Son geste se fait par cluster, pas par machine.
	IDK3s = "k3s"
)

// Catégories de services.
const (
	CatDB    = "db"
	CatCache = "cache"
	CatWeb   = "web"
	CatProxy = "proxy"
	CatSSH   = "ssh"
	CatKube  = "kube" // nœud Kubernetes (k3s)
)

// Product décrit un service connu.
type Product struct {
	ID       string // identifiant stable (report.Service.Name)
	Label    string // nom affiché
	Category string
	// EOL : produit sur endoflife.date ("" : pas de données de fin de support).
	EOL string
	// Packages : noms des paquets binaires du serveur (expression régulière complète).
	Packages *regexp.Regexp
	// Exes : noms de processus (comm) du serveur.
	Exes []string
	// Vendor : marques d'une version publiée par l'éditeur plutôt que par la distribution.
	Vendor []string
	// VendorPkgs : préfixes des paquets binaires propres au dépôt de l'éditeur.
	VendorPkgs []string
	// AlwaysVendor : jamais fourni par les distributions courantes (MongoDB).
	AlwaysVendor bool
	// NoCommand : la mise à jour suit une procédure de l'éditeur, pas une commande sûre.
	NoCommand bool
	// BranchInPackage : le nom du paquet porte la branche (postgresql-15) : le mettre à jour ne
	// change jamais de branche, même depuis le dépôt de l'éditeur.
	BranchInPackage bool
	// MajorOnly : la branche est le premier nombre de la version (PostgreSQL 10 et suivants).
	MajorOnly bool
	// JavaMain : serveur Java, reconnu à cette classe principale dans la ligne de commande de son
	// processus « java » ; il prend alors le nom Exes[0].
	JavaMain string
	// CPE : « éditeur:produit » au NIST (NVD), pour les serveurs qu'OSV ne connaît pas (dépôt de
	// l'éditeur, installation à la main). Vide : pas de rapprochement par CPE (OpenSSH : ses
	// versions « 9.2p1 » ne se comparent pas sûrement aux plages du NIST).
	CPE []string
}

// Catalog : les services reconnus, du plus courant au moins courant.
var Catalog = []Product{
	{
		ID: idPostgreSQL, Label: "PostgreSQL", Category: CatDB, EOL: idPostgreSQL, MajorOnly: true, BranchInPackage: true,
		CPE: []string{"postgresql:postgresql"},
		// Debian/Ubuntu : postgresql-15 ; RPM : postgresql-server, postgresql16-server (PGDG) ;
		// Alpine : postgresql16 ; Arch : postgresql. Le paquet « postgresql » de Debian est un
		// métapaquet de postgresql-common : il ne compte que s'il n'y a rien de plus précis.
		Packages: regexp.MustCompile(`^(postgresql-\d+|postgresql\d*-server|postgresql\d+)$`),
		Exes:     []string{"postgres", "postmaster"},
		Vendor:   []string{"pgdg"},
	},
	{
		ID: idMariaDB, Label: "MariaDB", Category: CatDB, EOL: idMariaDB,
		CPE:        []string{"mariadb:mariadb"},
		Packages:   regexp.MustCompile(`(?i)^mariadb-server(-core)?(-\d[\d.]*)?$`),
		Exes:       []string{"mariadbd", exeMysqld},
		Vendor:     []string{"+maria~", "maria~"},
		VendorPkgs: []string{"MariaDB-"},
	},
	{
		ID: idMySQL, Label: "MySQL", Category: CatDB, EOL: idMySQL,
		CPE:        []string{"oracle:mysql", "oracle:mysql_server"},
		Packages:   regexp.MustCompile(`^(mysql-server(-core)?(-\d[\d.]*)?|mysql-community-server(-core)?)$`),
		Exes:       []string{exeMysqld},
		Vendor:     []string{"debian1", "ubuntu2"}, // dépôt MySQL : « 8.0.36-1debian12 »
		VendorPkgs: []string{"mysql-community-"},
	},
	{
		ID: idMongoDB, Label: "MongoDB", Category: CatDB, EOL: idMongoDB, AlwaysVendor: true, NoCommand: true,
		CPE:      []string{"mongodb:mongodb"},
		Packages: regexp.MustCompile(`^(mongodb-org-server|mongodb-enterprise-server|mongodb-server|mongodb)$`),
		Exes:     []string{"mongod"},
	},
	{
		ID: idRedis, Label: "Redis", Category: CatCache, EOL: idRedis,
		CPE:      []string{"redis:redis"},
		Packages: regexp.MustCompile(`^(redis-server|redis\d*)$`),
		Exes:     []string{"redis-server"},
		Vendor:   []string{"rl1~"}, // dépôt packages.redis.io : « 6:7.2.4-1rl1~jammy1 »
	},
	{
		ID: idValkey, Label: "Valkey", Category: CatCache, EOL: idValkey,
		CPE:      []string{"lfprojects:valkey"},
		Packages: regexp.MustCompile(`^(valkey-server|valkey)$`),
		Exes:     []string{"valkey-server"},
	},
	{
		ID: idMemcached, Label: "Memcached", Category: CatCache,
		CPE:      []string{"memcached:memcached"},
		Packages: regexp.MustCompile(`^memcached$`),
		Exes:     []string{"memcached"},
	},
	{
		// Paquets du dépôt d'Elastic (jamais dans les distributions), ou archive dans /opt. Le
		// processus est « java » : la classe principale le désigne. Avant la 8, la sécurité est
		// coupée par défaut : un nœud joignable répond à quiconque.
		ID: idElastic, Label: "Elasticsearch", Category: CatDB, EOL: idElastic, AlwaysVendor: true,
		CPE:      []string{"elastic:elasticsearch"},
		Packages: regexp.MustCompile(`^elasticsearch(-oss)?$`),
		Exes:     []string{idElastic},
		JavaMain: "org.elasticsearch.bootstrap.Elasticsearch",
	},
	{
		ID: idOpenSearch, Label: "OpenSearch", Category: CatDB, EOL: idOpenSearch, AlwaysVendor: true,
		CPE:      []string{"amazon:opensearch"},
		Packages: regexp.MustCompile(`^opensearch$`),
		Exes:     []string{idOpenSearch},
		JavaMain: "org.opensearch.bootstrap.OpenSearch",
	},
	{
		ID: idNginx, Label: idNginx, Category: CatWeb, EOL: idNginx,
		CPE:      []string{"f5:nginx", "nginx:nginx"},
		Packages: regexp.MustCompile(`^(nginx|nginx-(core|full|light|extras))$`),
		Exes:     []string{idNginx},
		Vendor:   []string{"~bookworm", "~bullseye", "~trixie", "~jammy", "~noble", "~focal", ".ngx"},
	},
	{
		ID: "apache", Label: "Apache httpd", Category: CatWeb, EOL: "apache-http-server",
		CPE:      []string{"apache:http_server"},
		Packages: regexp.MustCompile(`^(apache2|httpd|apache)$`),
		Exes:     []string{"apache2", "httpd"},
	},
	{
		ID: idHAProxy, Label: "HAProxy", Category: CatProxy, EOL: idHAProxy,
		CPE:      []string{"haproxy:haproxy"},
		Packages: regexp.MustCompile(`^haproxy\d*$`),
		Exes:     []string{idHAProxy},
	},
	{
		ID: "openssh", Label: "OpenSSH", Category: CatSSH,
		Packages: regexp.MustCompile(`^(openssh-server|openssh)$`),
		Exes:     []string{"sshd"},
	},
	{
		// k3s s'installe par son script (get.k3s.io), sans paquet : le binaire multi-appel est
		// déplié sous /var/lib/rancher/k3s/data/<empreinte>/bin et tourne sous les noms
		// k3s-server ou k3s-agent. Ses branches suivent celles de Kubernetes (k3s 1.33 =
		// Kubernetes 1.33) : endoflife.date ne connaît pas k3s, la fin de support est celle de
		// la branche de Kubernetes. Au NIST, ses failles sont publiées sous k3s:k3s.
		ID: IDK3s, Label: "k3s", Category: CatKube, EOL: "kubernetes", NoCommand: true,
		CPE:      []string{"k3s:k3s"},
		Packages: regexp.MustCompile(`^k3s$`),
		Exes:     []string{"k3s-server", "k3s-agent"},
	},
}

// Lookup renvoie le produit d'identifiant id.
func Lookup(id string) (Product, bool) {
	for _, p := range Catalog {
		if p.ID == id {
			return p, true
		}
	}
	return Product{}, false
}

// Label : le nom affiché d'un service (l'identifiant s'il n'est pas au catalogue).
func Label(id string) string {
	if p, ok := Lookup(id); ok {
		return p.Label
	}
	return id
}

// exeWanted : les noms de processus du catalogue.
func exeWanted() map[string]bool {
	m := map[string]bool{}
	for _, p := range Catalog {
		for _, e := range p.Exes {
			m[e] = true
		}
	}
	for e := range engineExes { // moteurs de conteneurs (Engine) : lus, jamais des services
		m[e] = true
	}
	m[exeJava] = true // reconnu ensuite par sa classe principale (javaProduct)
	return m
}

// javaProduct : le nom de service d'un processus « java » qui fait tourner un serveur du
// catalogue (Exes[0]), "" pour toute autre application Java.
func javaProduct(cmdline string) string {
	for _, p := range Catalog {
		if p.JavaMain != "" && strings.Contains(cmdline, p.JavaMain) {
			return p.Exes[0]
		}
	}
	return ""
}

var leadingVersion = regexp.MustCompile(`^\d+(\.\d+)*`)

// Upstream : la version amont d'une version de paquet. « 1:10.11.6-0+deb12u1 » → « 10.11.6 »,
// « 15.4-1.pgdg120+1 » → « 15.4 », « 16.2-r0 » → « 16.2 ». "" si elle ne commence pas par un nombre.
func Upstream(v string) string {
	if i := strings.IndexByte(v, ':'); i > 0 && isDigits(v[:i]) {
		v = v[i+1:]
	}
	return leadingVersion.FindString(v)
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Branch : la branche maintenue d'une version amont, telle que la nomment les éditeurs (et
// endoflife.date) : « 15 » pour PostgreSQL 15.4, « 7.0 » pour MongoDB 7.0.5, « 9.6 » pour
// PostgreSQL 9.6.24 (avant la version 10, la branche avait deux nombres).
func (p Product) Branch(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) == 0 || parts[0] == "" {
		return ""
	}
	if p.MajorOnly {
		if n, err := strconv.Atoi(parts[0]); err == nil && n >= 10 {
			return parts[0]
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return parts[0] + "." + parts[1]
}

// IsVendor : la version du paquet vient du dépôt de l'éditeur (PGDG, MariaDB, MongoDB…), pas de
// la distribution. Les avis de la distribution (Debian, Ubuntu) ne la décrivent alors pas : ses
// failles s'y comparent mal, sa fin de support est celle de l'éditeur.
func (p Product) IsVendor(pkg, version string) bool {
	if p.AlwaysVendor {
		return true
	}
	for _, pre := range p.VendorPkgs {
		if strings.HasPrefix(pkg, pre) {
			return true
		}
	}
	for _, m := range p.Vendor {
		if strings.Contains(version, m) {
			return true
		}
	}
	return false
}

// imageRepos : dernier élément du nom d'image (sans registre ni tag) → produit. Images
// officielles (postgres, mongo, redis…), de Bitnami (bitnami/postgresql), de l'éditeur
// (mongodb/mongodb-community-server, mysql/mysql-server, valkey/valkey) et PostGIS.
var imageRepos = map[string]string{
	"postgres": idPostgreSQL, "postgresql": idPostgreSQL, "postgis": idPostgreSQL,
	"mongo": idMongoDB, "mongodb": idMongoDB, "mongodb-community-server": idMongoDB, "mongodb-enterprise-server": idMongoDB,
	"redis": idRedis, "redis-stack-server": idRedis,
	"valkey":       idValkey,
	"mysql":        idMySQL,
	"mariadb":      idMariaDB,
	"memcached":    idMemcached,
	"mysql-server": idMySQL,
	// docker.elastic.co/elasticsearch/elasticsearch, bitnami/elasticsearch, opensearchproject/opensearch
	"elasticsearch": idElastic,
	"opensearch":    idOpenSearch,
}

// ProductOfImage : le produit qu'une image de conteneur fait tourner (« postgres:16-alpine »,
// « docker.io/bitnami/redis:7.2 »), faux pour toute autre image.
func ProductOfImage(image string) (Product, bool) {
	ref, _, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	repo, _, _ := strings.Cut(ref, ":")
	id, ok := imageRepos[strings.ToLower(repo)]
	if !ok {
		return Product{}, false
	}
	return Lookup(id)
}
