package bump

import "strings"

// Change est une ligne de version modifiée par une demande de fusion : l'ancienne et la
// nouvelle valeur, et les lignes voisines du hunk (où se lit le nom de l'image ou du chart).
type Change struct{ File, Old, New, Context string }

// ParsePatch lit le patch d'un fichier d'une PR (format de l'API GitHub : des hunks « @@ »).
// Une entrée par paire de lignes supprimée / ajoutée ; la valeur est la version, pas la ligne.
func ParsePatch(file, patch string) []Change {
	var out []Change
	var hunk []string
	flush := func() {
		if len(hunk) == 0 {
			return
		}
		var ctx []string
		for _, l := range hunk {
			ctx = append(ctx, l[1:])
		}
		context := strings.Join(ctx, "\n")
		for i := 0; i < len(hunk); {
			if hunk[i][0] != '-' {
				i++
				continue
			}
			var minus, plus []string
			for ; i < len(hunk) && hunk[i][0] == '-'; i++ {
				minus = append(minus, hunk[i][1:])
			}
			for ; i < len(hunk) && hunk[i][0] == '+'; i++ {
				plus = append(plus, hunk[i][1:])
			}
			for k := 0; k < len(minus) && k < len(plus); k++ {
				o, n := versionOf(minus[k]), versionOf(plus[k])
				if o != "" && n != "" && o != n {
					out = append(out, Change{File: file, Old: o, New: n, Context: context})
				}
			}
		}
		hunk = nil
	}
	for _, l := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			flush()
		case strings.HasPrefix(l, "\\"):
		case l == "":
			hunk = append(hunk, " ")
		case l[0] == '-' || l[0] == '+' || l[0] == ' ':
			hunk = append(hunk, l)
		}
	}
	flush()
	return out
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
	name := strings.ToLower(d.Name)
	short := name[strings.LastIndex(name, "/")+1:]
	return short != "" && strings.Contains(strings.ToLower(c.Context), short)
}
