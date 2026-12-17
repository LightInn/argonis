package store

import "strings"

// notBootedKernel dit si le paquet (source, version) est un noyau installé qui ne tourne pas :
// la source est celle d'un paquet du noyau en cours, dans une autre version. kernelPkgs sont les
// « source version » du noyau en cours ; vide, rien n'est conclu.
func notBootedKernel(kernelPkgs []string, name, version string) bool {
	sameSource := false
	for _, kp := range kernelPkgs {
		src, ver, _ := strings.Cut(kp, " ")
		if src != name {
			continue
		}
		if ver == version {
			return false
		}
		sameSource = true
	}
	return sameSource
}
