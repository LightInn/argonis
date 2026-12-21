package services

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// javaCmd : la ligne de commande d'un serveur Java, ses options de JVM d'abord (plus de 4 Kio,
// comme une vraie), sa classe principale à la fin.
func javaCmd(props []string, main string, after ...string) string {
	args := []string{"/usr/share/elasticsearch/jdk/bin/java"}
	for i := range 80 {
		args = append(args, "-XX:+Option"+strings.Repeat("x", 40)+string(rune('a'+i%26)))
	}
	args = append(args, props...)
	args = append(args, "--module-path", "/usr/share/elasticsearch/lib", "-m", "org.elasticsearch.server/"+main)
	return strings.Join(append(args, after...), "\x00") + "\x00"
}

// Elasticsearch et OpenSearch tournent sous le nom « java » : la classe principale les
// reconnaît, une autre application Java (Jenkins) est laissée de côté.
func TestDetectJavaServers(t *testing.T) {
	f := newFakeProc(t)
	f.write("net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:23F0 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 3001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:2454 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 3002 1 0000000000000000 100 0 0 10 0
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 3003 1 0000000000000000 100 0 0 10 0
`)
	f.proc("100", "java", "/usr/share/elasticsearch/jdk/bin/java", hostNS, "3001", "3002")
	f.write("100/cmdline", javaCmd([]string{"-Des.path.home=/usr/share/elasticsearch", "-Des.path.conf=/etc/elasticsearch"}, "org.elasticsearch.bootstrap.Elasticsearch"))
	f.proc("200", "java", "/opt/jenkins/jdk/bin/java", hostNS, "3003")
	f.write("200/cmdline", "java\x00-jar\x00/usr/share/java/jenkins.war\x00")
	f.proc("300", "java", "/opt/opensearch-2.11.1/jdk/bin/java", hostNS)
	f.write("300/cmdline", javaCmd([]string{"-Dopensearch.path.home=/opt/opensearch-2.11.1"}, "org.opensearch.bootstrap.OpenSearch"))
	procs, ok := ReadProc(f.root)
	if !ok || len(procs) != 2 || procs[0].Name != "elasticsearch" || procs[1].Name != "opensearch" {
		t.Fatalf("processus : %+v", procs)
	}
	if propValue(procs[0].Args, "-Des.path.conf") != "/etc/elasticsearch" {
		t.Errorf("arguments de la JVM perdus : %d", len(procs[0].Args))
	}
	got := Detect([]report.Package{deb("elasticsearch", "7.17.9", "elasticsearch")}, procs, true)
	want := []report.Service{
		{Name: "elasticsearch", Version: "7.17.9", Package: "elasticsearch", Source: "elasticsearch", Ecosystem: "Debian:12", State: StateRunning, Listen: []string{"0.0.0.0:9200", "127.0.0.1:9300"}, Vendor: true},
		{Name: "opensearch", Version: "2.11.1", State: StateRunning},
	}
	if len(got) != 2 || !equal(got[0], want[0]) || !equal(got[1], want[1]) || got[1].VersionFrom != FromPath {
		t.Fatalf("services :\n%+v", got)
	}
	for _, s := range got {
		if !Valid(s) {
			t.Errorf("rejeté : %+v", s)
		}
	}
	if p, ok := ProductOfImage("docker.elastic.co/elasticsearch/elasticsearch:7.17.9"); !ok || p.ID != idElastic {
		t.Error("image d'Elastic")
	}
	if p, ok := ProductOfImage("opensearchproject/opensearch:2"); !ok || p.ID != idOpenSearch {
		t.Error("image d'OpenSearch")
	}
}

// searchRoot : une racine avec un fichier de configuration.
func searchRoot(t *testing.T, file, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Extrait du fichier livré par le paquet d'Elasticsearch 7 (tout en commentaires), ouvert au réseau.
const es7Open = `# ======================== Elasticsearch Configuration =========================
#
#cluster.name: my-application
#
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
#
#network.host: 192.168.0.1
network.host: 0.0.0.0
discovery.type: single-node
`

// Ce que le paquet d'Elasticsearch 8 ajoute à l'installation (configuration automatique).
const es8Auto = `path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
#----------------------- BEGIN SECURITY AUTO CONFIGURATION -----------------------
xpack.security.enabled: true
xpack.security.enrollment.enabled: true
xpack.security.http.ssl:
  enabled: true
  keystore.path: certs/http.p12
xpack.security.transport.ssl:
  enabled: true
  verification_mode: certificate
cluster.initial_master_nodes: ["es1"]
http.host: 0.0.0.0
#----------------------- END SECURITY AUTO CONFIGURATION -------------------------
`

// Sécurité coupée en clés imbriquées, la façon courante de « simplifier » une installation 8.
const es8Off = `network:
  host: 0.0.0.0
xpack:
  security:
    enabled: false
    enrollment:
      enabled: false
`

func TestSearchConfig(t *testing.T) {
	es := func(v string) report.Service { return report.Service{Name: idElastic, Version: v} }
	etc := "etc/elasticsearch/elasticsearch.yml"
	file := "/etc/elasticsearch/elasticsearch.yml"
	cases := []struct {
		name  string
		root  string
		svc   report.Service
		args  []string
		risks []report.ConfigLine
		line  int // ligne de l'adresse d'écoute
	}{
		{"7 sans réglage", searchRoot(t, etc, es7Open), es("7.17.9"), nil, []report.ConfigLine{{Code: RiskNoAuth, File: file}}, 9},
		{"8 configuré par le paquet", searchRoot(t, etc, es8Auto), es("8.15.0"), nil, nil, 13},
		// QA 9 : network.host local réglé avant, le paquet ouvre http.host ensuite : c'est lui.
		{"8, network.host local puis http.host ouvert", searchRoot(t, etc, "network.host: 127.0.0.1\n"+es8Auto), es("8.15.0"), nil, nil, 14},
		{"8, http.host ouvert puis network.host local", searchRoot(t, etc, "http.host: 0.0.0.0\nnetwork.host: \"localhost\"\n"), es("8.15.0"), nil, nil, 1},
		{"8 coupé, clés imbriquées", searchRoot(t, etc, es8Off), es("8.15.0"), nil, []report.ConfigLine{{Code: RiskNoAuth, File: file, Line: 5}}, 2},
		{"8 sans réglage : actif par défaut", searchRoot(t, etc, es7Open), es("8.15.0"), nil, nil, 9},
		{"version inconnue : pas de conclusion", searchRoot(t, etc, es7Open), es(""), nil, nil, 9},
		{"7, réglé par -E", searchRoot(t, etc, es7Open), es("7.17.9"), []string{"java", "-Expack.security.enabled=true"}, nil, 9},
		{"8, coupé par -E", searchRoot(t, etc, es8Auto), es("8.15.0"), []string{"java", "-E", "xpack.security.enabled=false"}, []report.ConfigLine{{Code: RiskNoAuth}}, 13},
		{
			name:  "dossier de -Des.path.conf",
			root:  searchRoot(t, "srv/es/config/elasticsearch.yml", es8Off),
			svc:   es("8.15.0"),
			args:  []string{"java", "-Des.path.conf=/srv/es/config"},
			risks: []report.ConfigLine{{Code: RiskNoAuth, File: "/srv/es/config/elasticsearch.yml", Line: 5}},
			line:  2,
		},
		{
			name:  "OpenSearch coupé",
			root:  searchRoot(t, "etc/opensearch/opensearch.yml", "network.host: 0.0.0.0\nplugins.security.disabled: true\n"),
			svc:   report.Service{Name: idOpenSearch, Version: "2.11.1"},
			risks: []report.ConfigLine{{Code: RiskNoAuth, File: "/etc/opensearch/opensearch.yml", Line: 2}},
			line:  1,
		},
		{"OpenSearch par défaut", searchRoot(t, "etc/opensearch/opensearch.yml", "network.host: 0.0.0.0\n"), report.Service{Name: idOpenSearch, Version: "1.3.0"}, nil, nil, 1},
	}
	for _, c := range cases {
		got := ReadConfig(c.root, c.svc, c.args)
		if got == nil {
			t.Errorf("%s : rien lu", c.name)
			continue
		}
		if !reflect.DeepEqual(got.Risks, c.risks) {
			t.Errorf("%s : risques %+v, attendu %+v", c.name, got.Risks, c.risks)
		}
		if got.Listen == nil || got.Listen.Line != c.line {
			t.Errorf("%s : écoute %+v", c.name, got.Listen)
		}
		if cl := CleanConfig(c.svc.Name, got); len(c.risks) > 0 && (cl == nil || len(cl.Risks) != len(c.risks)) {
			t.Errorf("%s : risque retiré à l'ingestion : %+v", c.name, cl)
		}
	}
}

// Relecture : passer network.host à 127.0.0.1 sortirait un nœud de son cluster (le transport,
// 9300, y passe aussi). La ligne n'est dite sans risque que pour http.host, ou pour un nœud
// seul ; la marque passe l'ingestion.
func TestSearchListenLocalOK(t *testing.T) {
	etc := "etc/elasticsearch/elasticsearch.yml"
	es := report.Service{Name: idElastic, Version: "8.15.0"}
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"http.host d'un nœud du paquet", es8Auto, true},
		{"network.host d'un nœud seul", "network.host: 0.0.0.0\n", true},
		{"network.host, single-node", "network.host: 0.0.0.0\ndiscovery.seed_hosts: [\"a\"]\ndiscovery.type: single-node\n", true},
		{"network.host d'un cluster", "cluster.name: prod\nnetwork.host: 10.0.0.5\ndiscovery.seed_hosts: [\"10.0.0.6\", \"10.0.0.7\"]\n", false},
		{"network.host, maîtres initiaux en bloc", "network.host: 0.0.0.0\ncluster.initial_master_nodes:\n  - es1\n  - es2\n", false},
		{"network:\n  host imbriqué d'un cluster", "network:\n  host: 0.0.0.0\ndiscovery:\n  seed_hosts: [\"b\"]\n", false},
	}
	for _, c := range cases {
		got := CleanConfig(idElastic, ReadConfig(searchRoot(t, etc, c.body), es, nil))
		if got == nil || got.Listen == nil {
			t.Errorf("%s : écoute non lue", c.name)
			continue
		}
		if ok := got.Listen.Code == ListenLocalOK; ok != c.ok {
			t.Errorf("%s : sans risque %v, attendu %v (%+v)", c.name, ok, c.ok, got.Listen)
		}
	}
	// Les voisins passés par -E comptent aussi.
	for _, args := range [][]string{{"java", "-Ediscovery.seed_hosts=10.0.0.6"}, {"java", "-E", "cluster.initial_master_nodes=es1,es2"}} {
		got := ReadConfig(searchRoot(t, etc, "network.host: 0.0.0.0\n"), es, args)
		if got == nil || got.Listen == nil || got.Listen.Code == ListenLocalOK {
			t.Errorf("%v : cluster par la ligne de commande non vu : %+v", args, got)
		}
	}
}
