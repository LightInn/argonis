package services

import (
	"net/netip"
	"path"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// ---- Elasticsearch, OpenSearch ----

// searchConf : ce qui distingue les deux produits dans leur configuration.
type searchConf struct {
	file   string // nom du fichier (elasticsearch.yml)
	prop   string // préfixe des propriétés de la JVM (-Des.path.conf, -Dopensearch.path.conf)
	etc    string // dossier du paquet (/etc/elasticsearch)
	key    string // réglage qui coupe la sécurité
	off    string // valeur qui la coupe
	before int    // version majeure avant laquelle la sécurité est coupée par défaut (0 : jamais)
}

var searchConfs = map[string]searchConf{
	// Elasticsearch : xpack.security.enabled, faux par défaut avant la 8 (licence basique).
	idElastic: {file: "elasticsearch.yml", prop: "-Des.path.", etc: "/etc/elasticsearch", key: "xpack.security.enabled", off: "false", before: 8},
	// OpenSearch : le plugin de sécurité est livré actif ; plugins.security.disabled le coupe.
	idOpenSearch: {file: "opensearch.yml", prop: "-Dopensearch.path.", etc: "/etc/opensearch", key: "plugins.security.disabled", off: "true"},
}

// search : l'adresse d'écoute (network.host, http.host…) et la sécurité, dans le fichier YAML
// (clés à points ou imbriquées) et dans les options « -E clé=valeur » de la ligne de commande.
func (r *confReader) search(name, version string, args []string) *report.ServiceConfig {
	sc, ok := searchConfs[name]
	if !ok {
		return nil
	}
	c := &report.ServiceConfig{}
	file, ls := r.first(searchCandidates(sc, args)...)
	value, where, set := "", report.ConfigLine{Code: RiskNoAuth, File: file}, false
	for _, kv := range yamlFlat(ls) {
		switch kv.key {
		case "network.host", "network.bind_host", "http.host", "http.bind_host":
			// La ligne qui ouvre : un network.host local suivi d'un http.host: 0.0.0.0 (ce
			// qu'écrit le paquet deb de la 8) désigne http.host.
			if c.Listen == nil || !loopbackHost(kv.value) {
				c.Listen = &report.ConfigLine{File: file, Line: kv.line}
			}
		case sc.key:
			value, where.Line, set = kv.value, kv.line, true
		}
	}
	if v, ok := cliSetting(args, sc.key); ok { // « -E clé=valeur » l'emporte sur le fichier
		value, where, set = v, report.ConfigLine{Code: RiskNoAuth}, true
	}
	switch {
	case set && strings.EqualFold(value, sc.off):
		c.Risks = append(c.Risks, where)
	case !set && file != "" && sc.before > 0 && majorBelow(version, sc.before):
		c.Risks = append(c.Risks, where) // réglage absent : la valeur par défaut coupe la sécurité
	}
	return c
}

// searchCandidates : où chercher le fichier : dossier de -D….path.conf, config/ sous
// -D….path.home, puis le dossier du paquet.
func searchCandidates(sc searchConf, args []string) []string {
	var cands []string
	if conf := propValue(args, sc.prop+"conf"); conf != "" {
		cands = append(cands, path.Join(conf, sc.file))
	}
	if home := propValue(args, sc.prop+"home"); home != "" {
		cands = append(cands, path.Join(home, "config", sc.file))
	}
	return append(cands, path.Join(sc.etc, sc.file))
}

// cliSetting : la dernière valeur d'un réglage passé par « -Eclé=valeur » ou « -E clé=valeur ».
func cliSetting(args []string, key string) (value string, set bool) {
	for i, a := range args {
		opt, ok := strings.CutPrefix(a, "-E")
		if !ok {
			continue
		}
		if opt == "" && i+1 < len(args) {
			opt = args[i+1] // en deux arguments
		}
		if k, v, found := strings.Cut(opt, "="); found && strings.TrimSpace(k) == key {
			value, set = unquote(v), true
		}
	}
	return value, set
}

// propValue : la valeur d'une propriété de la JVM (« -Des.path.conf=/etc/elasticsearch »).
func propValue(args []string, prop string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, prop+"="); ok && path.IsAbs(v) {
			return v
		}
	}
	return ""
}

// majorBelow : la version est connue et sa majeure est sous n.
func majorBelow(version string, n int) bool {
	major, _, _ := strings.Cut(version, ".")
	m, err := strconv.Atoi(major)
	return err == nil && m < n
}

// yamlKV : un réglage d'un fichier YAML, sa clé complète (« xpack.security.enabled ») et sa ligne.
type yamlKV struct {
	key, value string
	line       int
}

// yamlFlat : les réglages d'un fichier YAML simple (celui d'Elasticsearch), les clés imbriquées
// jointes par des points. Les listes et les blocs sur plusieurs lignes sont ignorés.
func yamlFlat(ls []line) []yamlKV {
	type level struct {
		indent int
		key    string
	}
	var stack []level
	var out []yamlKV
	for _, l := range ls {
		t := strings.TrimRight(l.text, " \t\r")
		trimmed := strings.TrimLeft(t, " ")
		indent := len(t) - len(trimmed)
		if strings.HasPrefix(trimmed, "-") || trimmed == "" {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		k = unquote(k)
		full := k
		if len(stack) > 0 {
			full = stack[len(stack)-1].key + "." + k
		}
		if v = strings.TrimSpace(v); v == "" {
			stack = append(stack, level{indent, full})
			continue
		}
		out = append(out, yamlKV{key: full, value: unquote(v), line: l.n})
	}
	return out
}

// loopbackHost : la valeur d'un réglage d'écoute d'Elasticsearch ou d'OpenSearch ne vise que
// la boucle locale (127.0.0.1, ::1, localhost, _local_).
func loopbackHost(v string) bool {
	v = strings.Trim(strings.TrimSpace(v), `"'[]`)
	if v == "localhost" || v == "_local_" {
		return true
	}
	a, err := netip.ParseAddr(v)
	return err == nil && a.Unmap().IsLoopback()
}
