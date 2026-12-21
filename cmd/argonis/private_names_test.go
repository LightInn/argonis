package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// privateWords : empreintes SHA-256 de noms réels (personnes, comptes, dépôts et identifiants
// d'un vrai serveur) qui n'ont rien à faire dans le dépôt. Les noms ne sont pas écrits ici : un
// test ou un exemple prend une valeur neutre de même forme (image construite sur place sans
// registre, UUID Coolify de 12 ou 8 caractères, login GitHub). Un nom s'ajoute par l'empreinte de
// sa forme en minuscules (printf %s nom | sha256sum).
var privateWords = map[string]bool{
	"277ce3bb0cf4b78f05b253bd2114c686c35f88543059d28adb03d14a06b01699": true,
	"36a9c80096167e8f4afa017df578c7de091d42687192ba360d4e205dc9478d3e": true,
	"4dba746e0a7c12960b6bd830e07953ae659949725bc1e9dbc2f3838109a317c3": true,
	"5c3c9a3838d11ba87fff616cd2b8bbc223db317217cd58adb159285ab6024346": true,
	"6177321eac992341d1ad0823a07e76bfc4ee6909db120e377ea303fdc216756c": true,
	"78e516e86124c057135bdc9f6354c501c18be5d3c79b6733a5de9ca5a29ad129": true,
	"814eb1ec67f7e9827476bc20c179085f7b9c6fac471d5cd6f45209212af15834": true,
	"b02eba66782034fa61eae73ddb287b905fc4ab976dfeaa5b9a683cf7d667f52e": true,
	"b6154ed866cd1d3573cc217992e01ced7a0e280720ef0bd1a7d9504d786f8358": true,
	"cb6961a13abc7c3db5b36e0c0a76eb30f2406f8fe8a20d92abcb0574fca05315": true,
	"cb8f5d7a53df8b8d20ae6769d56530ea9dde26f1a11b7dea95ecb44e5c444504": true,
	"d610ca9f00be8e12e5709058aaba25717bee11b95cb230d6b112a125b92c77b5": true,
}

// privateExempt : fichiers où un nom est voulu (crédit d'auteur).
var privateExempt = map[string]bool{"docs/design/atlas.md": true}

// Mots d'un fichier : suites de lettres et chiffres, et les mêmes jointes par des traits d'union
// (« org-nom/dépôt » donne org-nom, org, nom et dépôt).
var (
	plainWord  = regexp.MustCompile(`[\p{L}\p{N}]+`)
	hyphenWord = regexp.MustCompile(`[\p{L}\p{N}]+(?:-[\p{L}\p{N}]+)+`)
)

// Aucun des noms de privateWords ne revient dans un fichier suivi par git.
func TestNoPrivateNamesInTree(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("git ls-files : %v", err)
	}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if name == "" || privateExempt[name] {
			continue
		}
		path := filepath.Join(repoRoot, name)
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
			continue // lien symbolique, fichier supprimé de l'arbre de travail
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			continue // binaire
		}
		text := strings.ToLower(string(data))
		seen := map[string]bool{}
		for _, re := range []*regexp.Regexp{plainWord, hyphenWord} {
			for _, w := range re.FindAllString(text, -1) {
				if seen[w] || len(w) < 4 {
					continue
				}
				seen[w] = true
				sum := sha256.Sum256([]byte(w))
				if privateWords[hex.EncodeToString(sum[:])] {
					t.Errorf("%s : un nom réel de privateWords (empreinte %x) : le remplacer par une valeur neutre de même forme", name, sum)
				}
			}
		}
	}
}
