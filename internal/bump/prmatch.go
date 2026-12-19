package bump

import "strings"

// Change est une ligne de version modifiée par une demande de fusion : l'ancienne et la
// nouvelle valeur, et les lignes voisines du hunk (où se lit le nom de l'image ou du chart).
type Change struct{ File, Old, New, Context string }

// ParsePatch lit le patch d'un fichier d'une PR (format de l'API GitHub : des hunks « @@ »).
// Une entrée par paire de lignes supprimée / ajoutée ; la valeur est la version, pas la ligne.
func ParsePatch(file, patch string) []Change {
	var out []Change
	hunk := make([]string, 0, 32)
	for _, l := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			out = append(out, hunkChanges(file, hunk)...)
			hunk = hunk[:0]
		case strings.HasPrefix(l, "\\"):
		case l == "":
			hunk = append(hunk, " ")
		case l[0] == '-' || l[0] == '+' || l[0] == ' ':
			hunk = append(hunk, l)
		}
	}
	return append(out, hunkChanges(file, hunk)...)
}

// hunkChanges apparie, dans un hunk, chaque suite de lignes supprimées à la suite de lignes
// ajoutées qui la suit, ligne à ligne.
func hunkChanges(file string, hunk []string) []Change {
	var out []Change
	for i := 0; i < len(hunk); {
		if hunk[i][0] != '-' {
			i++
			continue
		}
		start := i
		minus := takeRun(hunk, &i, '-')
		plus := takeRun(hunk, &i, '+')
		for k := 0; k < len(minus) && k < len(plus); k++ {
			o, n := versionOf(minus[k]), versionOf(plus[k])
			if o != "" && n != "" && o != n {
				out = append(out, Change{File: file, Old: o, New: n, Context: blockContext(hunk, start+k)})
			}
		}
	}
	return out
}

// takeRun lit les lignes consécutives qui commencent par mark, sans ce signe.
func takeRun(hunk []string, i *int, mark byte) []string {
	var run []string
	for ; *i < len(hunk) && hunk[*i][0] == mark; *i++ {
		run = append(run, hunk[*i][1:])
	}
	return run
}

// versionOf : la valeur de version d'une ligne « clé: valeur », « clé = "valeur" » ou
// « image: nom:tag » (le tag), sans guillemets ni opérateur de plage.
func versionOf(line string) string {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
	i := strings.IndexAny(line, ":=")
	if i < 0 {
		return ""
	}
	key, val := strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
	val = strings.Trim(val, `"'`)
	if f := strings.Fields(val); len(f) > 1 {
		val = strings.Trim(f[len(f)-1], `"'`)
	}
	if strings.EqualFold(key, "image") {
		if c := strings.LastIndex(val, ":"); c > strings.LastIndex(val, "/") && c >= 0 {
			val = val[c+1:]
		}
	}
	return val
}

// Matches dit si le changement est celui de cette dépendance : même fichier, ancienne valeur
// égale à la version actuelle, et le nom de la dépendance se lit dans le hunk. Jamais approximatif.
func Matches(c Change, d Dep) bool {
	if c.File != d.File || strings.Trim(c.Old, `"'`) != strings.Trim(d.Current, `"'`) {
		return false
	}
	short := strings.ToLower(d.Name)
	short = short[strings.LastIndex(short, "/")+1:]
	n := nameIn(c.Context)
	return short != "" && n == short
}

// nameKeys : les clés qui nomment ce que la ligne de version modifie.
var nameKeys = map[string]bool{"name": true, "repository": true, "chart": true, "image": true, "source": true}

// blockContext : du plus proche nom (clé name, repository, chart, image, source) au-dessus de la
// ligne modifiée, jusqu'à cette ligne (sans les lignes ajoutées). Vide si aucun nom : jamais
// de correspondance au hasard avec un mot du voisinage.
func blockContext(hunk []string, at int) string {
	var lines []string
	for i := at; i >= 0; i-- {
		if hunk[i][0] == '+' {
			continue
		}
		lines = append([]string{hunk[i][1:]}, lines...)
		if nameKeys[keyOf(hunk[i][1:])] {
			return strings.Join(lines, "\n")
		}
	}
	return ""
}

func keyOf(line string) string {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
	i := strings.IndexAny(line, ":=")
	if i < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(line[:i]))
}

// nameIn : le nom porté par la première ligne du contexte, réduit à son dernier segment.
func nameIn(context string) string {
	first, _, _ := strings.Cut(context, "\n")
	i := strings.IndexAny(first, ":=")
	if i < 0 {
		return ""
	}
	v := strings.Trim(strings.TrimSpace(first[i+1:]), `"'`)
	v = strings.TrimPrefix(v, "oci://")
	if j := strings.Index(v, "@"); j > 0 {
		v = v[:j]
	}
	if j := strings.LastIndex(v, ":"); j > strings.LastIndex(v, "/") && j >= 0 {
		v = v[:j]
	}
	return strings.ToLower(v[strings.LastIndex(v, "/")+1:])
}
