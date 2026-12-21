package services

import (
	"bufio"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Réglages dangereux, lus dans les fichiers de configuration des bases sans rien exécuter ni se
// connecter. Seuls l'emplacement (fichier, ligne) et le code du réglage sont gardés : aucune
// valeur n'est copiée, ni mot de passe ni adresse. Les fichiers sont lus par le collecteur
// (root) ; un réglage passé dans la ligne de commande compte aussi (fichier vide).
const (
	// RiskNoPassword : Redis ou Valkey n'exige aucun mot de passe (ni requirepass ni ACL) et
	// son mode protégé est coupé : il répond à quiconque le joint.
	RiskNoPassword = "no_password"
	// RiskNoAuth : MongoDB n'exige pas d'authentification (security.authorization), ou la
	// sécurité d'Elasticsearch (xpack.security.enabled) ou d'OpenSearch (plugins.security.disabled)
	// est coupée.
	RiskNoAuth = "no_auth"
	// RiskTrustRemote : pg_hba.conf accepte sans mot de passe (trust) une adresse non locale.
	RiskTrustRemote = "trust_remote"
	// RiskSkipGrants : MySQL ou MariaDB démarré avec skip-grant-tables, sans aucun droit.
	RiskSkipGrants = "skip_grants"
)

// riskOf : les risques qu'un produit peut porter (vérifié à l'ingestion).
var riskOf = map[string][]string{
	idPostgreSQL: {RiskTrustRemote},
	idMongoDB:    {RiskNoAuth},
	idRedis:      {RiskNoPassword},
	idValkey:     {RiskNoPassword},
	idMySQL:      {RiskSkipGrants},
	idMariaDB:    {RiskSkipGrants},
	idElastic:    {RiskNoAuth},
	idOpenSearch: {RiskNoAuth},
}

// Bornes de lecture : un fichier de configuration tient en quelques dizaines de Kio.
const (
	maxConfigFile  = 1 << 20
	maxConfigFiles = 32
	maxRisks       = 8
)

// ReadConfig lit la configuration d'un service sous root (« / », ou la racine inventoriée).
// args : la ligne de commande d'un de ses processus (nil : inconnue). nil : aucun fichier lu et
// rien dans la ligne de commande.
func ReadConfig(root string, svc report.Service, args []string) *report.ServiceConfig {
	rt, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}
	defer func() { _ = rt.Close() }()
	r := &confReader{rt: rt}
	var c *report.ServiceConfig
	switch svc.Name {
	case idPostgreSQL:
		c = r.postgres(svc.Version, args)
	case idRedis, idValkey:
		c = r.redis(svc.Name, args)
	case idMongoDB:
		c = r.mongo(args)
	case idMySQL, idMariaDB:
		c = r.mysql(args)
	case idMemcached:
		c = r.memcached()
	case idElastic, idOpenSearch:
		c = r.search(svc.Name, svc.Version, args)
	default:
		return nil
	}
	if c == nil {
		return nil
	}
	c.Files = r.files
	if len(c.Risks) > maxRisks {
		c.Risks = c.Risks[:maxRisks]
	}
	if len(c.Files) == 0 && c.Listen == nil && len(c.Risks) == 0 {
		return nil
	}
	return c
}

// ArgsOf : la ligne de commande d'un processus du service (le premier lu), nil sinon.
func ArgsOf(name string, procs []Process) []string {
	prod, ok := Lookup(name)
	if !ok {
		return nil
	}
	for _, p := range procs {
		if p.Host && slices.Contains(prod.Exes, p.Name) && len(p.Args) > 0 {
			return p.Args
		}
	}
	return nil
}

// confReader lit des fichiers sous une racine, en retenant ceux qu'il a lus.
type confReader struct {
	rt    *os.Root // garde-fou : rien ne s'ouvre hors de la racine
	files []string
	limit int // fichiers lus au plus (0 : maxConfigFiles)
}

// line : une ligne utile d'un fichier, et son numéro.
type line struct {
	n    int
	text string
}

// read : les lignes d'un fichier (sans commentaire ni ligne vide), ok faux s'il est absent.
func (r *confReader) read(p string) ([]line, bool) {
	limit := r.limit
	if limit == 0 {
		limit = maxConfigFiles
	}
	if !path.IsAbs(p) || len(r.files) >= limit || slices.Contains(r.files, p) {
		return nil, false
	}
	f, err := r.open(p)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, false
	}
	r.files = append(r.files, p)
	var out []line
	sc := bufio.NewScanner(io.LimitReader(f, maxConfigFile))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for n := 1; sc.Scan(); n++ {
		t := sc.Text()
		if i := strings.IndexByte(t, '#'); i >= 0 {
			t = t[:i]
		}
		if strings.TrimSpace(t) != "" {
			out = append(out, line{n, t})
		}
	}
	return out, true
}

// open ouvre p sous la racine. Ses liens symboliques se résolvent sous cette même racine, à
// chaque élément du chemin (/etc/mysql/my.cnf → /etc/alternatives/my.cnf → …) : un lien
// absolu dans la racine d'une instance désigne un fichier de l'instance, pas de l'hôte. os.Root
// les refuserait (absolus) ; il ouvre ensuite le chemin résolu, sans lien, et refuse toute sortie.
func (r *confReader) open(p string) (*os.File, error) {
	rel, err := r.resolve(p)
	if err != nil {
		return nil, err
	}
	return r.rt.Open(rel)
}

// resolve : p, absolu sous la racine, sans plus aucun lien symbolique, relatif à la racine
// (« etc/mysql/mariadb.cnf ») ; seize liens au plus. « .. » ne remonte pas au-dessus de la racine.
func (r *confReader) resolve(p string) (string, error) {
	todo := splitPath(p)
	var done []string
	for hops := 0; len(todo) > 0; {
		cur := path.Join(append(done, todo[0])...)
		fi, err := r.rt.Lstat(cur)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			done, todo = append(done, todo[0]), todo[1:]
			continue
		}
		hops++
		if hops > 16 {
			return "", os.ErrNotExist
		}
		target, err := r.rt.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !path.IsAbs(target) {
			target = path.Join("/", path.Join(done...), target)
		}
		todo, done = append(splitPath(target), todo[1:]...), nil
	}
	if len(done) == 0 {
		return "", os.ErrNotExist
	}
	return path.Join(done...), nil
}

// splitPath : les éléments d'un chemin, rapporté à la racine (« /a/../b » → [b]).
func splitPath(p string) []string {
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// first : le premier fichier présent parmi les candidats.
func (r *confReader) first(candidates ...string) (string, []line) {
	for _, c := range candidates {
		if ls, ok := r.read(c); ok {
			return c, ls
		}
	}
	return "", nil
}

// argValue : la valeur d'une option (« --config X », « --config=X », « -f X »).
func argValue(args []string, names ...string) string {
	for i, a := range args {
		for _, n := range names {
			if v, ok := strings.CutPrefix(a, n+"="); ok && strings.HasPrefix(n, "--") {
				return v
			}
			if a == n && i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

// hasArg : l'option est présente.
func hasArg(args []string, names ...string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		k, _, _ := strings.Cut(a, "=")
		return slices.Contains(names, k)
	})
}

// keyValue : « clé = valeur » ou « clé valeur », clé en minuscules.
func keyValue(t string) (key, value string) {
	t = strings.TrimSpace(t)
	if k, v, ok := strings.Cut(t, "="); ok && !strings.ContainsAny(strings.TrimSpace(k), " \t") {
		return strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
	}
	k, v, _ := strings.Cut(t, " ")
	if i := strings.IndexByte(k, '\t'); i >= 0 {
		k, v = k[:i], k[i+1:]+" "+v
	}
	return strings.ToLower(k), strings.TrimSpace(v)
}

// unquote retire les guillemets simples ou doubles d'une valeur.
func unquote(v string) string {
	return strings.Trim(strings.TrimSpace(v), `'"`)
}

// ---- PostgreSQL ----

// postgres : postgresql.conf (listen_addresses), postgresql.auto.conf (ALTER SYSTEM, qui
// l'emporte) et pg_hba.conf (trust pour une adresse non locale).
func (r *confReader) postgres(version string, args []string) *report.ServiceConfig {
	c := &report.ServiceConfig{}
	data := argValue(args, "-D")
	file, ls := r.first(pgCandidates(version, data, args)...)
	if file == "" {
		return c
	}
	hba := path.Join(path.Dir(file), "pg_hba.conf")
	if data == "" {
		data = path.Dir(file)
	}
	for _, l := range ls {
		switch k, v := keyValue(l.text); k {
		case "listen_addresses":
			c.Listen = &report.ConfigLine{File: file, Line: l.n}
		case "hba_file":
			hba = unquote(v)
		case "data_directory":
			data = unquote(v)
		}
	}
	r.pgAuto(c, path.Join(data, "postgresql.auto.conf"))
	r.pgHBA(c, hba)
	return c
}

// pgCandidates : où chercher postgresql.conf (option du processus, dossier de données, puis
// emplacements de Debian, de Red Hat, d'Arch et de l'image officielle).
func pgCandidates(version, data string, args []string) []string {
	conf := argValue(args, "--config-file", "--config_file")
	if v := argValue(args, "-c"); strings.HasPrefix(v, "config_file=") {
		conf = unquote(strings.TrimPrefix(v, "config_file="))
	}
	switch {
	case conf != "":
		return []string{conf}
	case data != "":
		return []string{path.Join(data, "postgresql.conf")}
	}
	var cands []string
	if major, _, _ := strings.Cut(version, "."); major != "" {
		cands = append(cands, "/etc/postgresql/"+major+"/main/postgresql.conf", "/var/lib/pgsql/"+major+"/data/postgresql.conf")
	}
	return append(cands, "/var/lib/pgsql/data/postgresql.conf", "/var/lib/postgres/data/postgresql.conf", "/var/lib/postgresql/data/postgresql.conf")
}

// pgAuto : postgresql.auto.conf (ALTER SYSTEM) l'emporte sur postgresql.conf.
func (r *confReader) pgAuto(c *report.ServiceConfig, auto string) {
	als, _ := r.read(auto)
	for _, l := range als {
		if k, _ := keyValue(l.text); k == "listen_addresses" {
			c.Listen = &report.ConfigLine{File: auto, Line: l.n}
		}
	}
}

// pgHBA : les lignes de pg_hba.conf en trust pour une adresse non locale.
func (r *confReader) pgHBA(c *report.ServiceConfig, hba string) {
	hls, _ := r.read(hba)
	for _, l := range hls {
		if trustRemote(l.text) {
			c.Risks = append(c.Risks, report.ConfigLine{Code: RiskTrustRemote, File: hba, Line: l.n})
		}
	}
}

// trustRemote : une ligne de pg_hba.conf qui accepte sans mot de passe une adresse non locale.
// Format : type base rôle adresse [masque] méthode [options].
func trustRemote(t string) bool {
	f := strings.Fields(t)
	if len(f) < 5 || !strings.HasPrefix(f[0], "host") {
		return false // local (socket Unix), include, ligne incomplète
	}
	addr, method := strings.Trim(f[3], `"`), f[4]
	if _, err := netip.ParseAddr(f[4]); err == nil && len(f) >= 6 { // adresse et masque séparés
		method = f[5]
	}
	return method == "trust" && !localAddr(addr)
}

// localAddr : une adresse de pg_hba.conf limitée à la machine elle-même.
func localAddr(a string) bool {
	switch a {
	case "localhost", "samehost":
		return true
	}
	if p, err := netip.ParsePrefix(a); err == nil {
		return p.Addr().Unmap().IsLoopback() && p.Masked().Addr().Unmap().IsLoopback()
	}
	if ip, err := netip.ParseAddr(a); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false // all, samenet, nom d'hôte, réseau
}

// ---- Redis, Valkey ----

// redis : bind, requirepass, ACL et protected-mode, dans le fichier et ses include.
func (r *confReader) redis(name string, args []string) *report.ServiceConfig {
	c := &report.ServiceConfig{}
	var cands []string
	for _, a := range args {
		if strings.HasSuffix(a, ".conf") && path.IsAbs(a) {
			cands = append(cands, a)
		}
	}
	cands = append(cands, "/etc/"+name+"/"+name+".conf", "/etc/"+name+".conf", "/etc/"+name+"/6379.conf")
	file, ls := r.first(cands...)
	st := redisState{}
	if file != "" {
		st.scan(r, c, file, ls, 0)
	}
	// La ligne de commande l'emporte sur le fichier.
	if hasArg(args, "--requirepass", "--aclfile", "--user") {
		st.auth = true
	}
	if v := argValue(args, "--protected-mode"); v != "" {
		st.unprotected, st.where = v == "no", report.ConfigLine{Code: RiskNoPassword}
	}
	if !st.auth && st.unprotected {
		c.Risks = append(c.Risks, st.where)
	}
	return c
}

// redisState : ce que la configuration de Redis dit de son authentification.
type redisState struct {
	auth        bool // requirepass, aclfile ou utilisateurs déclarés : on ne conclut pas
	unprotected bool // protected-mode no
	where       report.ConfigLine
}

func (st *redisState) scan(r *confReader, c *report.ServiceConfig, file string, ls []line, depth int) {
	for _, l := range ls {
		k, v := keyValue(l.text)
		switch k {
		case "bind":
			c.Listen = &report.ConfigLine{File: file, Line: l.n}
		case "requirepass":
			st.auth = st.auth || unquote(v) != ""
		case "aclfile", "user":
			st.auth = true
		case "protected-mode":
			st.unprotected = strings.EqualFold(unquote(v), "no")
			st.where = report.ConfigLine{Code: RiskNoPassword, File: file, Line: l.n}
		case "include":
			if inc := unquote(v); depth < 2 && path.IsAbs(inc) {
				if ils, ok := r.read(inc); ok {
					st.scan(r, c, inc, ils, depth+1)
				}
			}
		}
	}
}

// ---- MongoDB ----

// mongo : security.authorization (ou keyFile, qui l'impose) et net.bindIp, dans le fichier
// YAML (ou l'ancien format « clé = valeur »), et --auth dans la ligne de commande.
func (r *confReader) mongo(args []string) *report.ServiceConfig {
	c := &report.ServiceConfig{}
	file := argValue(args, "--config", "-f")
	cands := []string{"/etc/mongod.conf", "/etc/mongodb.conf"}
	if file != "" {
		cands = []string{file}
	}
	file, ls := r.first(cands...)
	off := report.ConfigLine{Code: RiskNoAuth, File: file}
	auth := mongoScan(c, file, ls, &off) || hasArg(args, "--auth", "--keyFile")
	if !auth && (file != "" || len(args) > 0) {
		if file == "" {
			off = report.ConfigLine{Code: RiskNoAuth} // ni fichier ni --auth : ligne de commande
		}
		c.Risks = append(c.Risks, off)
	}
	return c
}

// mongoScan lit mongod.conf : l'adresse d'écoute dans c, la ligne de security.authorization
// dans off ; vrai quand l'authentification est exigée.
func mongoScan(c *report.ServiceConfig, file string, ls []line, off *report.ConfigLine) bool {
	auth, section := false, ""
	for _, l := range ls {
		k, v, top := mongoKey(l.text)
		if top {
			section = k
		}
		switch {
		case k == "auth" && top:
			auth = auth || v == "true"
		case k == "keyFile" || k == "keyfile": // une clé de réplication impose l'authentification
			auth = true
		case section == "security" && k == "authorization":
			auth = auth || v == "enabled"
			off.Line = l.n
		case strings.HasPrefix(strings.ToLower(k), "bindip") || strings.HasPrefix(k, "bind_ip"):
			c.Listen = &report.ConfigLine{File: file, Line: l.n}
		}
	}
	return auth
}

// mongoKey : clé et valeur d'une ligne de mongod.conf (YAML, ou l'ancien format « clé = valeur »),
// top vrai pour une clé de premier niveau.
func mongoKey(t string) (key, value string, top bool) {
	top = len(t) == len(strings.TrimLeft(t, " \t"))
	k, v, ok := strings.Cut(strings.TrimSpace(t), ":")
	if !ok { // ancien format : auth = true, bind_ip = …
		k, v = keyValue(t)
	}
	return strings.TrimSpace(k), unquote(v), top
}

// ---- MySQL, MariaDB ----

// mysql : skip-grant-tables et bind-address dans les fichiers d'option (avec !include et
// !includedir), et --skip-grant-tables dans la ligne de commande.
func (r *confReader) mysql(args []string) *report.ServiceConfig {
	c := &report.ServiceConfig{}
	files := []string{"/etc/my.cnf", "/etc/mysql/my.cnf"}
	if f := argValue(args, "--defaults-file"); f != "" {
		files = []string{f}
	} else if f := argValue(args, "--defaults-extra-file"); f != "" {
		files = append(files, f)
	}
	for _, f := range files {
		if ls, ok := r.read(f); ok {
			r.mysqlScan(c, f, ls, 0)
		}
	}
	if hasArg(args, "--skip-grant-tables", "--skip_grant_tables") {
		c.Risks = append(c.Risks, report.ConfigLine{Code: RiskSkipGrants})
	}
	return c
}

func (r *confReader) mysqlScan(c *report.ServiceConfig, file string, ls []line, depth int) {
	server := false
	for _, l := range ls {
		t := strings.TrimSpace(strings.SplitN(l.text, ";", 2)[0])
		switch {
		case strings.HasPrefix(t, "["):
			server = serverSection(strings.Trim(t, "[] "))
		case strings.HasPrefix(t, "!include ") && depth < 2:
			if inc := strings.TrimSpace(t[len("!include "):]); path.IsAbs(inc) {
				if ils, ok := r.read(inc); ok {
					r.mysqlScan(c, inc, ils, depth+1)
				}
			}
		case strings.HasPrefix(t, "!includedir ") && depth < 2:
			r.mysqlDir(c, strings.TrimSpace(t[len("!includedir "):]), depth)
		case server:
			mysqlOption(c, t, report.ConfigLine{File: file, Line: l.n})
		}
	}
}

// mysqlOption : une option d'une section du serveur.
func mysqlOption(c *report.ServiceConfig, t string, at report.ConfigLine) {
	k, v := keyValue(t)
	switch strings.TrimPrefix(strings.ReplaceAll(k, "_", "-"), "loose-") {
	case "skip-grant-tables":
		if enabled(v) {
			at.Code = RiskSkipGrants
			c.Risks = append(c.Risks, at)
		}
	case "bind-address":
		c.Listen = &at
	}
}

// mysqlDir : les fichiers .cnf d'un dossier inclus, dans l'ordre alphabétique (celui de MySQL).
func (r *confReader) mysqlDir(c *report.ServiceConfig, dir string, depth int) {
	if !path.IsAbs(dir) {
		return
	}
	rel, err := r.resolve(dir)
	if err != nil {
		return
	}
	ents, err := fs.ReadDir(r.rt.FS(), rel)
	if err != nil {
		return
	}
	for _, e := range ents { // fs.ReadDir trie par nom
		if strings.HasSuffix(e.Name(), ".cnf") {
			f := path.Join(dir, e.Name())
			if ls, ok := r.read(f); ok {
				r.mysqlScan(c, f, ls, depth+1)
			}
		}
	}
}

// serverSection : une section lue par le serveur (mysqld, server, mariadb, mysqld-8.0…).
func serverSection(s string) bool {
	s = strings.ToLower(s)
	for _, p := range []string{exeMysqld, "server", "mariadb", "mariadbd"} {
		if s == p || strings.HasPrefix(s, p+"-") {
			return true
		}
	}
	return false
}

// enabled : une option booléenne de MySQL est active (sans valeur, 1, on, true).
func enabled(v string) bool {
	switch strings.ToLower(unquote(v)) {
	case "", "1", "on", "true", "yes":
		return true
	}
	return false
}

// ---- Memcached ----

// memcached : l'option -l de /etc/memcached.conf (Debian) ou de /etc/sysconfig/memcached.
func (r *confReader) memcached() *report.ServiceConfig {
	c := &report.ServiceConfig{}
	if ls, ok := r.read("/etc/memcached.conf"); ok {
		for _, l := range ls {
			if t := strings.TrimSpace(l.text); strings.HasPrefix(t, "-l ") || strings.HasPrefix(t, "--listen") {
				c.Listen = &report.ConfigLine{File: "/etc/memcached.conf", Line: l.n}
			}
		}
	}
	if ls, ok := r.read("/etc/sysconfig/memcached"); ok {
		for _, l := range ls {
			if k, _ := keyValue(l.text); k == "options" && strings.Contains(l.text, "-l") {
				c.Listen = &report.ConfigLine{File: "/etc/sysconfig/memcached", Line: l.n}
			}
		}
	}
	return c
}

// CleanConfig garde d'une configuration envoyée par un secondaire ce qui est sûr à afficher :
// chemins absolus sans caractère étranger, lignes plausibles, risques propres au produit.
func CleanConfig(name string, c *report.ServiceConfig) *report.ServiceConfig {
	if c == nil {
		return nil
	}
	out := &report.ServiceConfig{Files: cleanFiles(c.Files), Risks: cleanRisks(name, c.Risks)}
	if l := c.Listen; l != nil && l.Code == "" && validLine(*l) {
		out.Listen = &report.ConfigLine{File: l.File, Line: l.Line}
	}
	if len(out.Files) == 0 && out.Listen == nil && len(out.Risks) == 0 {
		return nil
	}
	return out
}

func cleanFiles(files []string) []string {
	var out []string
	for _, f := range files {
		if ValidExe(f) && len(out) < maxConfigFiles && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func cleanRisks(name string, rs []report.ConfigLine) []report.ConfigLine {
	var out []report.ConfigLine
	for _, rk := range rs {
		if slices.Contains(riskOf[name], rk.Code) && validLine(rk) && len(out) < maxRisks {
			out = append(out, rk)
		}
	}
	return out
}

func validLine(l report.ConfigLine) bool {
	return (l.File == "" || ValidExe(l.File)) && l.Line >= 0 && l.Line <= 1_000_000
}
