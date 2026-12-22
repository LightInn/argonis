package intrusion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Stage1 est la liste ordonnée des contrôles de fichiers, ceux de l'étape 1.
// Aucun ne parcourt l'arborescence : chacun lit des fichiers connus et ne liste que des
// dossiers plats de sa liste fermée.
func Stage1() []Check {
	return []Check{CheckAccounts, CheckSudoers, CheckPreload, CheckSSHKeys, CheckCron, CheckSystemd, CheckStartup, CheckPorts, CheckSSHLogins}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func trunc(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// skippable : le fichier n'existe pas (ou c'est un dossier) : ce n'est pas une erreur.
func skippable(err error) bool {
	return errors.Is(err, ErrNotExist) || errors.Is(err, ErrIsDir) || errors.Is(err, ErrNotRegular)
}

// unreadableEntry : l'élément lui-même ne se lit pas (lien en boucle, fichier trop gros), alors
// que la machine, elle, se lit. Le contrôle continue sans lui : s'arrêter là laisserait un intrus
// aveugler tout un dossier en posant un lien en boucle à côté de sa tâche.
func unreadableEntry(err error) bool {
	return errors.Is(err, ErrLinkLoop) || errors.Is(err, ErrTooLarge)
}

// keyUnreadable : début de la clé du signal d'un élément illisible.
const keyUnreadable = "illisible"

// unreadableObs : l'élément illisible devient lui-même un signal. Règle haute : un système
// installé n'a ni lien en boucle ni fichier de plus d'un Mo dans ces dossiers, et ce qu'il
// contient échappe au contrôle.
func unreadableObs(check, path string, err error) Observation {
	why := "lien en boucle"
	if errors.Is(err, ErrTooLarge) {
		why = "fichier trop gros"
	}
	return Observation{
		Check: check, Key: keyUnreadable + ":" + path, Kind: KindRule, Severity: SevHigh, Path: path,
		Title:  path + " : " + why + ", illisible",
		Detail: fmt.Sprintf("Argonis ne peut pas le lire (au plus %d Ko, liens suivis jusqu'à un fichier) ; les autres fichiers sont contrôlés. Un système installé n'en a pas : ce qu'il contient échappe au contrôle.", MaxFile>>10),
	}
}

// listDir liste un dossier plat ; un dossier absent donne une liste vide.
func listDir(ctx context.Context, e *Env, dir string) ([]string, error) {
	names, err := e.List(ctx, dir)
	if errors.Is(err, ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s : %w", dir, err)
	}
	return names, nil
}

// stateFile observe un fichier par son empreinte (passage incrémental). Aucune
// observation : fichier absent.
func stateFile(ctx context.Context, e *Env, check, prefix, title, path string, sev Severity) ([]Observation, error) {
	fp, info, data, err := e.fingerprint(ctx, path)
	if skippable(err) {
		return nil, nil
	}
	if unreadableEntry(err) {
		return []Observation{unreadableObs(check, path, err)}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	expected, reason, pkg := e.origin(ctx, path, fp, data)
	return []Observation{{
		Check: check, Key: prefix + path, Kind: KindState, Severity: sev, Title: title + path,
		Fingerprint: fp, Path: path, Size: info.Size, ModTime: info.ModTime, Expected: expected, Reason: reason, Package: pkg,
	}}, nil
}

// filesState observe une liste de fichiers fixes puis le contenu plat de dossiers.
func filesState(ctx context.Context, e *Env, check, prefix, title string, sev Severity, files, dirs []string) ([]Observation, error) {
	var out []Observation
	add := func(p string) error {
		o, err := stateFile(ctx, e, check, prefix, title, p, sev)
		out = append(out, o...)
		return err
	}
	for _, f := range files {
		if err := add(f); err != nil {
			return nil, err
		}
	}
	for _, d := range dirs {
		names, err := listDir(ctx, e, d)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if err := add(d + "/" + n); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// readHashed lit un petit fichier dont on a besoin du contenu (règles) et rend son empreinte.
func readHashed(ctx context.Context, e *Env, path string) (data []byte, fp string, ok bool, err error) {
	b, err := e.Read(ctx, path)
	if skippable(err) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, fmt.Errorf("%s : %w", path, err)
	}
	return b, sha(b), true, nil
}

// Commandes qui en lancent une autre : on regarde alors le programme réellement lancé.
var (
	wrapperCmds     = map[string]bool{"sudo": true, "nice": true, "ionice": true, "nohup": true, "env": true, "exec": true, "setsid": true, "timeout": true}
	interpreterCmds = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "php": true, "node": true}
	// Dossiers cachés usuels et légitimes (environnements virtuels, gestionnaires de versions).
	benignHidden = map[string]bool{".venv": true, ".local": true, ".cargo": true, ".nvm": true, ".rbenv": true, ".pyenv": true, ".config": true, ".npm": true, ".bun": true, ".deno": true, ".asdf": true}
)

func baseName(p string) string { return p[strings.LastIndex(p, "/")+1:] }

// execWord rend le programme que lance la commande : on saute les affectations (VAR=x), les
// enveloppes (nohup, nice…) et les interpréteurs avec leurs options (sh -c, python -u…).
func execWord(cmd string) string {
	wrapped := false
	for _, t := range strings.Fields(cmd) {
		t = strings.Trim(t, "\"'`(")
		switch {
		case t == "":
		case !strings.HasPrefix(t, "/") && strings.Contains(t, "="):
		case wrapped && strings.HasPrefix(t, "-"):
		case wrapperCmds[baseName(t)] || interpreterCmds[baseName(t)]:
			wrapped = true
		default:
			return t
		}
	}
	return ""
}

// suspiciousCommand : la commande lance un programme situé dans un dossier temporaire ou caché.
// Seul le programme compte, pas ses arguments (find /tmp -delete, --bind unix:/tmp/x.sock).
func suspiciousCommand(cmd string) bool {
	w := execWord(cmd)
	for _, pre := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(w, pre) {
			return true
		}
	}
	parts := strings.Split(w, "/")
	for i := 1; i < len(parts)-1; i++ { // dossiers seulement, pas le fichier lui-même
		if c := parts[i]; len(c) > 1 && c[0] == '.' && c != ".." && !benignHidden[c] {
			return true
		}
	}
	return false
}

// CheckSudoers suit /etc/sudoers et /etc/sudoers.d.
var CheckSudoers = Check{ID: checkSudoers, Removal: true, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	return filesState(ctx, e, "sudoers", "sudoers:", "Fichier sudoers : ", SevHigh,
		[]string{"/etc/sudoers"}, []string{"/etc/sudoers.d"})
}}

// CheckStartup suit les fichiers qui s'exécutent au démarrage ou à la connexion.
var CheckStartup = Check{ID: "demarrage", Removal: true, Scope: scopeUnitEnv, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	out, err := filesState(ctx, e, "demarrage", "startup:", "Fichier de démarrage ou d'accès : ", SevHigh,
		[]string{
			"/etc/rc.local", sshdConfig, "/etc/ld.so.conf",
			// Environnement de k3s, chargé par son unité (les fichiers absents sont ignorés).
			"/etc/default/k3s", "/etc/default/k3s-agent", "/etc/sysconfig/k3s", "/etc/sysconfig/k3s-agent",
		},
		[]string{"/etc/profile.d", "/etc/ld.so.conf.d", "/etc/pam.d", "/etc/ssh/sshd_config.d"})
	for i := range out {
		if k3sEnvFiles[out[i].Path] {
			out[i].Since = scopeUnitEnv
		}
	}
	return out, err
}}

// CheckPreload : /etc/ld.so.preload doit être vide ou absent (technique classique de rootkit).
var CheckPreload = Check{ID: checkPreload, Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	b, err := e.Read(ctx, "/etc/ld.so.preload")
	if skippable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("/etc/ld.so.preload : %w", err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return []Observation{{
				Check: checkPreload, Key: checkPreload, Kind: KindRule, Severity: SevCritical,
				Title:       "/etc/ld.so.preload n'est pas vide",
				Fingerprint: sha(b),
				Detail:      "Une bibliothèque est injectée dans tous les programmes lancés sur la machine.",
			}}, nil
		}
	}
	return nil, nil
}}
