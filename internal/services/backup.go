package services

import (
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/rootfs"
)

// Sauvegardes des bases, cherchées sans rien exécuter ni se connecter : configuration d'un
// outil de sauvegarde (pgBackRest, barman, borgmatic…), tâche planifiée (cron, minuteur systemd)
// qui lance un outil ou un dump (pg_dump, mysqldump, mongodump), script appelé par cette tâche,
// dump récent dans /var/backups, archive_command de PostgreSQL. Ce qu'on ne voit pas d'ici
// (instantané de l'hébergeur, sauvegarde tirée par une autre machine) n'est pas trouvé : le geste
// dit « aucune sauvegarde trouvée », jamais « aucune sauvegarde ».

// Outils reconnus (report.Backup.Tool).
const (
	ToolDump = "dump" // fichier de dump récent dans /var/backups
)

// BackupProducts : les bases dont on cherche la sauvegarde. Les caches (Redis, Memcached) se
// reconstruisent, Elasticsearch a ses instantanés (path.repo) : non couverts.
var BackupProducts = []string{idPostgreSQL, idMariaDB, idMySQL, idMongoDB}

var sqlProducts = []string{idPostgreSQL, idMariaDB, idMySQL}

// backupTools : outil → bases qu'il sauvegarde (vide : toutes, sauvegarde de fichiers).
var backupTools = map[string][]string{
	"pgbackrest": {idPostgreSQL}, "barman": {idPostgreSQL}, "pg_dump": {idPostgreSQL}, "pg_dumpall": {idPostgreSQL},
	"pg_basebackup": {idPostgreSQL}, "pg_probackup": {idPostgreSQL}, "autopostgresqlbackup": {idPostgreSQL}, "wal-e": {idPostgreSQL},
	"mysqldump": {idMariaDB, idMySQL}, "mariadb-dump": {idMariaDB, idMySQL}, "mariabackup": {idMariaDB}, "mariadb-backup": {idMariaDB},
	"xtrabackup": {idMySQL, idMariaDB}, "mydumper": {idMySQL, idMariaDB}, "automysqlbackup": {idMySQL, idMariaDB}, "mysqlpump": {idMySQL},
	"mongodump": {idMongoDB},
	"wal-g":     {idPostgreSQL, idMariaDB, idMySQL, idMongoDB},
	"borgmatic": nil, "restic": nil, "borg": nil,
}

// ValidBackupTool : un outil connu (vérifié à l'ingestion).
func ValidBackupTool(t string) bool {
	_, ok := backupTools[t]
	return ok || t == ToolDump
}

// toolWord : un outil de backupTools comme mot entier d'une commande.
var toolWord = func() *regexp.Regexp {
	names := make([]string, 0, len(backupTools))
	for t := range backupTools {
		names = append(names, regexp.QuoteMeta(t))
	}
	// Les plus longs d'abord : pg_dumpall avant pg_dump, borgmatic avant borg.
	slices.SortFunc(names, func(a, b string) int { return len(b) - len(a) })
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])(` + strings.Join(names, "|") + `)(?:$|[^A-Za-z0-9_-])`)
}()

// Bornes de lecture.
const (
	maxBackupFile  = 256 << 10
	maxBackupFiles = 200
	maxDumpEntries = 2000
	// DumpFresh : un dump plus ancien ne compte pas (une sauvegarde arrêtée depuis des semaines
	// n'en est plus une).
	DumpFresh = 8 * 24 * time.Hour
)

// Backups : ce que la machine sauvegarde, par base (produit du catalogue).
type Backups struct {
	found map[string]report.Backup
	ok    bool // la racine a pu être lue
}

// For : la sauvegarde trouvée pour ce service ; Found faux si rien n'a été trouvé ; nil pour un
// produit non couvert, ou quand la machine n'a pas pu être lue.
func (b Backups) For(svc report.Service) *report.Backup {
	if !b.ok || !slices.Contains(BackupProducts, svc.Name) {
		return nil
	}
	if f, ok := b.found[svc.Name]; ok {
		return &f
	}
	return &report.Backup{}
}

// FindBackups cherche les sauvegardes sous root (« / » ou la racine inventoriée). configs : les
// fichiers de configuration déjà lus des services (archive_command de postgresql.conf).
func FindBackups(root string, configs []string, now time.Time) Backups {
	rt, err := rootfs.Open(root)
	if err != nil {
		return Backups{}
	}
	defer func() { _ = rt.Close() }()
	if _, err := rt.Stat("etc"); err != nil {
		return Backups{}
	}
	s := &backupScan{r: &confReader{rt: rt, limit: maxBackupFiles}, found: map[string]report.Backup{}}
	s.toolConfigs()
	s.archiveCommand(configs)
	s.schedules()
	s.dumps(now)
	return Backups{found: s.found, ok: true}
}

type backupScan struct {
	r     *confReader
	found map[string]report.Backup
}

// note : une sauvegarde de ces bases (toutes si products est vide), la première trouvée gardée.
func (s *backupScan) note(products []string, b report.Backup) {
	b.Found = true
	if len(products) == 0 {
		products = BackupProducts
	}
	for _, p := range products {
		if _, ok := s.found[p]; !ok {
			s.found[p] = b
		}
	}
}

// lines : les lignes utiles d'un fichier (sans commentaire), dans les bornes de lecture.
func (s *backupScan) lines(p string) ([]line, bool) {
	return s.r.read(p)
}

// script : p est un script (« #! » en tête) ; un binaire ne se lit pas.
func (s *backupScan) script(p string) bool {
	f, err := s.r.open(p)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > maxBackupFile {
		return false
	}
	b := make([]byte, 2)
	n, _ := io.ReadFull(f, b)
	return n == 2 && string(b) == "#!"
}

// toolConfigs : la configuration d'un outil de sauvegarde dédié.
func (s *backupScan) toolConfigs() {
	for _, c := range []struct {
		tool  string
		files []string
	}{
		{"pgbackrest", []string{"/etc/pgbackrest.conf", "/etc/pgbackrest/pgbackrest.conf"}},
		{"barman", []string{"/etc/barman.conf"}},
	} {
		for _, f := range c.files {
			if ls, ok := s.lines(f); ok && len(ls) > 0 {
				s.note(backupTools[c.tool], report.Backup{Tool: c.tool, File: f})
				break
			}
		}
	}
	s.borgmatic()
}

// borgmatic : une configuration de borgmatic. Ses crochets vident les bases nommées ; sans
// crochet, il copie des fichiers (toutes les bases, copiées à chaud).
func (s *backupScan) borgmatic() {
	for _, f := range append([]string{"/etc/borgmatic/config.yaml", "/etc/borgmatic/config.yml"}, s.dir("/etc/borgmatic.d", ".yaml", ".yml")...) {
		if ls, ok := s.lines(f); ok && len(ls) > 0 {
			s.note(borgmaticHooks(ls), report.Backup{Tool: "borgmatic", File: f})
		}
	}
}

var borgmaticHook = map[string][]string{
	"postgresql_databases": {idPostgreSQL}, "mysql_databases": {idMySQL, idMariaDB},
	"mariadb_databases": {idMariaDB}, "mongodb_databases": {idMongoDB},
}

// borgmaticHooks : les bases que les crochets d'une configuration de borgmatic vident.
func borgmaticHooks(ls []line) []string {
	var dbs []string
	for _, l := range ls {
		for hook, prods := range borgmaticHook {
			if strings.Contains(l.text, hook) {
				dbs = append(dbs, prods...)
			}
		}
	}
	return dbs
}

// archiveCommand : l'archivage continu de PostgreSQL vers un outil (archive_command).
func (s *backupScan) archiveCommand(configs []string) {
	for _, f := range configs {
		if path.Base(f) != "postgresql.conf" && path.Base(f) != "postgresql.auto.conf" {
			continue
		}
		ls, _ := s.lines(f)
		for _, l := range ls {
			if k, v := keyValue(l.text); k == "archive_command" {
				if t := toolIn(v); t != "" {
					s.note([]string{idPostgreSQL}, report.Backup{Tool: t, File: f})
				}
			}
		}
	}
}

// unitDirs : les dossiers d'unités de systemd, celui de l'administrateur d'abord.
var unitDirs = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// schedules : les tâches cron et les minuteurs systemd activés qui lancent une sauvegarde, et
// les scripts qu'ils appellent (un niveau).
func (s *backupScan) schedules() {
	files := make([]string, 1, 64)
	files[0] = "/etc/crontab"
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs", "/var/spool/cron"} {
		files = append(files, s.dir(d)...)
	}
	for _, timer := range s.enabledTimers() {
		files = append(files, s.timerService(timer)...)
	}
	for _, f := range files {
		ls, ok := s.lines(f)
		if !ok {
			continue
		}
		s.scanCommands(f, ls, true)
	}
}

// enabledTimers : les minuteurs activés, c'est-à-dire liés dans un dossier « *.wants »
// (systemctl enable), sans doublon. Un minuteur livré ou écrit mais jamais activé ne lance
// rien : postgresql-common pose pg_dump@.timer et pg_basebackup@.timer sur toute machine Debian
// ou Ubuntu à PostgreSQL, sans les activer.
func (s *backupScan) enabledTimers() []string {
	var out []string
	for _, d := range unitDirs {
		for _, w := range s.subdirs(d, ".wants") {
			for _, t := range s.dir(w, ".timer") {
				if n := path.Base(t); !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// timerService : le service qu'un minuteur lance (Unit=, sinon le même nom), cherché dans les
// dossiers d'unités.
func (s *backupScan) timerService(timer string) []string {
	unit := strings.TrimSuffix(timer, ".timer") + ".service"
	f, masked := s.unitFile(timer)
	if masked {
		return nil
	}
	if f != "" {
		ls, _ := s.lines(f)
		for _, l := range ls {
			if k, v, ok := strings.Cut(strings.TrimSpace(l.text), "="); ok && strings.TrimSpace(k) == "Unit" {
				unit = strings.TrimSpace(v)
			}
		}
	}
	if strings.Contains(unit, "/") {
		return nil
	}
	if f, masked := s.unitFile(unit); f != "" && !masked {
		return []string{f}
	}
	return nil
}

// unitFile : le fichier d'une unité dans les dossiers de systemd ("" : absent), le premier
// trouvé l'emportant comme pour systemd. Une instance (« pg_dump@15-main.timer ») se lit dans son
// modèle (« pg_dump@.timer ») quand elle n'a pas de fichier à elle. masked : l'unité est masquée
// (systemctl mask la pointe vers /dev/null, et laisse son lien dans .wants) : elle ne tourne pas.
func (s *backupScan) unitFile(name string) (file string, masked bool) {
	names := []string{name}
	if pre, rest, ok := strings.Cut(name, "@"); ok {
		if i := strings.LastIndexByte(rest, '.'); i > 0 {
			names = append(names, pre+"@"+rest[i:])
		}
	}
	for _, n := range names {
		for _, d := range unitDirs {
			p := path.Join(d, n)
			if s.masked(p) {
				return "", true
			}
			if _, err := s.r.resolve(p); err == nil {
				return p, false
			}
		}
	}
	return "", false
}

// masked : p est un lien vers /dev/null (unité masquée), directement ou par une chaîne de liens.
func (s *backupScan) masked(p string) bool {
	dir, err := s.r.resolve(path.Dir(p))
	if err != nil {
		return false
	}
	if t, err := s.r.rt.Readlink(path.Join(dir, path.Base(p))); err == nil && path.Clean(t) == "/dev/null" {
		return true
	}
	rel, err := s.r.resolve(p)
	return err == nil && rel == "dev/null"
}

// scanCommands : un outil nommé dans les lignes d'un fichier ; follow : suivre aussi les scripts
// qu'elles appellent (chemins absolus), sur un niveau.
func (s *backupScan) scanCommands(f string, ls []line, follow bool) {
	for _, l := range ls {
		if t := toolIn(l.text); t != "" {
			s.note(backupTools[t], report.Backup{Tool: t, File: f})
			continue
		}
		if !follow {
			continue
		}
		for _, p := range scriptPaths(l.text) {
			if !s.script(p) {
				continue
			}
			if sls, ok := s.lines(p); ok {
				s.scanCommands(p, sls, false)
			}
		}
	}
}

// toolIn : le premier outil de sauvegarde nommé dans une ligne ("" : aucun).
func toolIn(t string) string {
	if m := toolWord.FindStringSubmatch(t); m != nil {
		return m[1]
	}
	return ""
}

// scriptPaths : les chemins absolus d'une ligne de commande qui peuvent être des scripts
// (« /usr/local/bin/sauvegarde.sh ») ; ni /dev, ni /proc, ni un dossier de données.
func scriptPaths(t string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' || r == ';' || r == '"' || r == '\'' }) {
		w = strings.TrimPrefix(w, "-")
		if !strings.HasPrefix(w, "/") || strings.HasPrefix(w, "/dev/") || strings.HasPrefix(w, "/proc/") || !ValidExe(w) {
			continue
		}
		if !slices.Contains(out, w) && len(out) < 4 {
			out = append(out, w)
		}
	}
	return out
}

// dir : les fichiers d'un dossier (ceux qui finissent par l'un des suffixes, s'il y en a), triés.
func (s *backupScan) dir(d string, suffixes ...string) []string {
	rel, err := s.r.resolve(d)
	if err != nil {
		return nil
	}
	ents, err := fs.ReadDir(s.r.rt.FS(), rel)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if len(suffixes) > 0 && !slices.ContainsFunc(suffixes, func(x string) bool { return strings.HasSuffix(e.Name(), x) }) {
			continue
		}
		out = append(out, path.Join(d, e.Name()))
		if len(out) >= 256 {
			break
		}
	}
	return out
}

// subdirs : les sous-dossiers d'un dossier dont le nom finit par suffix, triés.
func (s *backupScan) subdirs(d, suffix string) []string {
	rel, err := s.r.resolve(d)
	if err != nil {
		return nil
	}
	ents, err := fs.ReadDir(s.r.rt.FS(), rel)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && strings.HasSuffix(e.Name(), suffix) {
			out = append(out, path.Join(d, e.Name()))
		}
	}
	return out
}

// dumps : un fichier de dump récent sous /var/backups (trois niveaux au plus). Le nom dit la
// base (pg, postgres, mysql, maria, mongo) ; un .sql sans indice vaut pour les bases SQL.
func (s *backupScan) dumps(now time.Time) {
	rel, err := s.r.resolve("/var/backups")
	if err != nil {
		return
	}
	seen := 0
	_ = fs.WalkDir(s.r.rt.FS(), rel, func(p string, d fs.DirEntry, err error) error {
		seen++
		if seen > maxDumpEntries {
			return fs.SkipAll
		}
		if err != nil {
			return fs.SkipDir // dossier illisible : WalkDir passe au suivant
		}
		if d.IsDir() {
			if strings.Count(strings.TrimPrefix(p, rel), "/") >= 3 {
				return fs.SkipDir
			}
			return nil
		}
		prods := dumpProducts(strings.ToLower(p))
		if len(prods) == 0 {
			return nil
		}
		if freshDump(d, now) {
			s.note(prods, report.Backup{Tool: ToolDump, File: "/" + p})
		}
		return nil
	})
}

// freshDump : un fichier non vide, modifié depuis moins de DumpFresh.
func freshDump(d fs.DirEntry, now time.Time) bool {
	info, err := d.Info()
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && now.Sub(info.ModTime()) <= DumpFresh
}

var dumpExt = regexp.MustCompile(`\.(sql|dump|pgdump|backup|archive|bson|xbstream)(\.(gz|bz2|xz|zst|lz4|gpg|age))?$`)

// dumpProducts : les bases qu'un fichier de /var/backups sauvegarde, d'après son chemin.
func dumpProducts(p string) []string {
	if !dumpExt.MatchString(p) {
		return nil
	}
	switch {
	case strings.Contains(p, "mongo") || strings.Contains(p, ".bson") || strings.Contains(p, ".archive"):
		return []string{idMongoDB}
	case strings.Contains(p, "postgres") || strings.Contains(p, "pg_") || strings.Contains(p, "/pg") || strings.Contains(p, ".pgdump"):
		return []string{idPostgreSQL}
	case strings.Contains(p, "maria"):
		return []string{idMariaDB}
	case strings.Contains(p, "mysql") || strings.Contains(p, ".xbstream"):
		return []string{idMySQL, idMariaDB}
	case strings.Contains(p, ".sql"):
		return sqlProducts
	}
	return nil
}

// CleanBackup : ce qu'un secondaire dit de la sauvegarde d'un service, borné à un outil connu
// et un chemin sûr ; nil pour un produit non couvert.
func CleanBackup(name string, b *report.Backup) *report.Backup {
	if b == nil || !slices.Contains(BackupProducts, name) {
		return nil
	}
	out := &report.Backup{Found: b.Found}
	if b.Found && ValidBackupTool(b.Tool) {
		out.Tool = b.Tool
		if ValidExe(b.File) {
			out.File = b.File
		}
	}
	return out
}
