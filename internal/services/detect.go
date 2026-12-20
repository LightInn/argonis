package services

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// États d'un service (report.Service.State).
const (
	StateRunning = "running"
	StateStopped = "stopped"
)

// Detect reconnaît les services de la machine à partir de ses paquets et de ses processus.
// procOK faux : les processus n'ont pas pu être lus, l'état des services reste inconnu.
// Un serveur qui tourne sans paquet (installé à la main dans /opt…) est gardé, sans version.
func Detect(pkgs []report.Package, procs []Process, procOK bool) []report.Service {
	out := fromPackages(pkgs)
	running := map[int]bool{}
	for _, pr := range procs {
		j := owner(pr, out)
		if j < 0 {
			i := processOnly(pr.Name)
			if i < 0 || !pr.Host {
				// Sans preuve que le processus est celui de l'hôte (espace de montage illisible),
				// un serveur sans paquet peut être celui d'un conteneur : pas de service fantôme.
				continue
			}
			svc := report.Service{Name: Catalog[i].ID, Exe: cleanExe(pr.Exe)}
			svc.Version, svc.VersionFrom = ExeVersion(Catalog[i], pr.Exe, pr.Open)
			out = append(out, found{i, svc})
			j = len(out) - 1
		}
		running[j] = true
		for _, l := range pr.Listen {
			if !slices.Contains(out[j].svc.Listen, l) {
				out[j].svc.Listen = append(out[j].svc.Listen, l)
			}
		}
	}
	svcs := make([]report.Service, len(out))
	for j, f := range out {
		s := f.svc
		switch {
		case running[j]:
			s.State = StateRunning
		case procOK:
			s.State = StateStopped
		}
		slices.Sort(s.Listen)
		svcs[j] = s
	}
	slices.SortStableFunc(svcs, func(a, b report.Service) int {
		return cmp.Or(cmp.Compare(rank(a.Name), rank(b.Name)), cmp.Compare(a.Package, b.Package))
	})
	return svcs
}

// found : un service reconnu et l'index de son produit dans le catalogue.
type found struct {
	prod int
	svc  report.Service
}

// fromPackages : les services installés, un par paquet source et version (mariadb-server et
// mariadb-server-core sont le même service, nommé par le plus court).
func fromPackages(pkgs []report.Package) []found {
	var out []found
	seen := map[string]int{} // produit|source|version → index dans out
	for i, prod := range Catalog {
		for _, p := range pkgs {
			bin := binaryName(p)
			if !prod.Packages.MatchString(bin) || metaPackage(prod, bin, p.Version) {
				continue
			}
			v := Upstream(p.Version)
			k := prod.ID + "|" + p.Name + "|" + v
			if j, ok := seen[k]; ok {
				if len(bin) < len(out[j].svc.Package) {
					out[j].svc.Package = bin
				}
				continue
			}
			seen[k] = len(out)
			out = append(out, found{i, report.Service{
				Name: prod.ID, Version: v, Package: bin, Source: p.Name, Ecosystem: p.Ecosystem,
				Vendor: prod.IsVendor(bin, p.Version), Binaries: binariesOf(pkgs, p),
			}})
		}
	}
	return out
}

// binariesOf : les paquets binaires installés de la même source, dans la même version que le
// serveur (libpq5 vient de postgresql-15, libmariadb3 de mariadb, openssh-client d'openssh).
func binariesOf(pkgs []report.Package, server report.Package) []string {
	var out []string
	for _, p := range pkgs {
		if p.Name != server.Name || p.Version != server.Version || p.Ecosystem != server.Ecosystem {
			continue
		}
		if b := binaryName(p); ValidName(b) && !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out
}

// Rank : la place d'un produit dans le catalogue (-1 : inconnu), pour ranger les services.
func Rank(id string) int { return rank(id) }

func rank(id string) int {
	return slices.IndexFunc(Catalog, func(p Product) bool { return p.ID == id })
}

// owner : le service installé auquel appartient le processus (-1 : aucun). Quand plusieurs
// versions d'un même produit sont installées (postgresql-13 et postgresql-15 pendant une
// migration), le chemin de l'exécutable les départage (/usr/lib/postgresql/15/bin/postgres).
func owner(pr Process, out []found) int {
	best := -1
	for j, f := range out {
		prod, svc := Catalog[f.prod], f.svc
		if !slices.Contains(prod.Exes, pr.Name) {
			continue
		}
		if best < 0 {
			best = j
		}
		if b := prod.Branch(svc.Version); b != "" && pr.Exe != "" &&
			(strings.Contains(pr.Exe, "/"+b+"/") || strings.Contains(pr.Exe, "-"+b+"/")) {
			return j
		}
	}
	return best
}

// processOnly : le produit d'un serveur qui tourne sans paquet connu. Le produit dont c'est le
// nom principal l'emporte (mysqld est MySQL, même si MariaDB en garde l'alias).
func processOnly(name string) int {
	for i, p := range Catalog {
		if len(p.Exes) > 0 && p.Exes[0] == name {
			return i
		}
	}
	for i, p := range Catalog {
		if slices.Contains(p.Exes, name) {
			return i
		}
	}
	return -1
}

// metaPackage : le métapaquet « postgresql » de Debian (« 15+248 », source postgresql-common)
// n'est pas le serveur ; celui d'Arch (« 16.2-1 ») l'est.
func metaPackage(prod Product, bin, version string) bool {
	return prod.ID == idPostgreSQL && bin == idPostgreSQL && strings.Contains(version, "+")
}

// binaryName : le nom du paquet binaire, lu dans son PURL (« pkg:deb/debian/postgresql-15@… ») ;
// à défaut, le nom donné à OSV (le paquet source pour Debian).
func binaryName(p report.Package) string {
	u := p.PURL
	if !strings.HasPrefix(u, "pkg:") {
		return p.Name
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndexByte(u, '@'); i >= 0 {
		u = u[:i]
	}
	name := u[strings.LastIndexByte(u, '/')+1:]
	if n, err := url.PathUnescape(name); err == nil {
		name = n
	}
	if name == "" {
		return p.Name
	}
	return name
}
