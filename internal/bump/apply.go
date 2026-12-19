package bump

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Rewrite applique les mises à jour dans les fichiers du dépôt situé dans root.
// Chaque mise à jour modifie la seule ligne repérée à l'analyse ; si la ligne a changé
// entre-temps, elle est ignorée (renvoyée dans skipped) plutôt que devinée.
func Rewrite(root string, updates []Update) (applied, skipped []Update, err error) {
	byFile := map[string][]Update{}
	for _, u := range updates {
		byFile[u.File] = append(byFile[u.File], u)
	}
	for file, us := range byFile {
		a, s, err := rewriteFile(root, file, us)
		applied, skipped = append(applied, a...), append(skipped, s...)
		if err != nil {
			return applied, skipped, err
		}
	}
	return applied, skipped, nil
}

// rewriteFile applique les mises à jour d'un seul fichier, en gardant ses fins de ligne.
func rewriteFile(root, file string, us []Update) (applied, skipped []Update, err error) {
	path := filepath.Join(root, filepath.FromSlash(file))
	if rel, err := filepath.Rel(root, path); err != nil || strings.HasPrefix(rel, "..") {
		return nil, nil, fmt.Errorf("chemin hors du dépôt : %s", file)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	crlf := strings.Contains(string(raw), "\r\n")
	lines := strings.Split(string(raw), "\n")
	for _, u := range us {
		i := u.Line - 1
		if i < 0 || i >= len(lines) {
			skipped = append(skipped, u)
			continue
		}
		nl, ok := rewriteLine(lines[i], u)
		if !ok {
			skipped = append(skipped, u)
			continue
		}
		lines[i] = nl
		applied = append(applied, u)
	}
	out := strings.Join(lines, "\n")
	if crlf && !strings.Contains(out, "\r\n") {
		out = strings.ReplaceAll(out, "\n", "\r\n")
	}
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil { //nolint:gosec // G306 : fichier d'un dépôt git, lisible comme ses voisins
		return applied, skipped, err
	}
	return applied, skipped, nil
}

// rewriteLine remplace la version actuelle par la nouvelle dans la ligne.
func rewriteLine(line string, u Update) (string, bool) {
	switch u.Kind {
	case KindImage:
		return rewriteImageLine(line, u)
	case KindHelm, KindCollection, KindRole, KindProvider, KindModule, KindAction:
		return rewriteAfterSeparator(line, u)
	}
	return line, false
}

// rewriteImageLine : « image: nginx:1.25 » ou « newTag: 1.25 » ; sans tag, on l'ajoute.
func rewriteImageLine(line string, u Update) (string, bool) {
	if u.Current == tagLatest && !strings.Contains(line, u.Name+":") {
		i := strings.Index(line, u.Name)
		if i < 0 {
			return line, false
		}
		j := i + len(u.Name)
		return line[:j] + ":" + u.Latest + line[j:], true
	}
	i := strings.LastIndex(line, u.Current)
	if i <= 0 {
		return line, false
	}
	// Le tag suit « : » (image) ou un espace (newTag: 1.2), éventuellement des guillemets.
	if !strings.ContainsRune(": \"'", rune(line[i-1])) {
		return line, false
	}
	return line[:i] + u.Latest + line[i+len(u.Current):], true
}

// rewriteAfterSeparator remplace la version qui suit le nom (« : », « = » ou « @ »).
func rewriteAfterSeparator(line string, u Update) (string, bool) {
	sep := strings.IndexAny(line, ":=@")
	if u.Kind == KindAction {
		sep = strings.Index(line, "@")
	} else if sep < 0 {
		return line, false
	}
	i := strings.Index(line[sep:], u.Current)
	if i < 0 {
		return line, false
	}
	i += sep
	return line[:i] + u.Latest + line[i+len(u.Current):], true
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
