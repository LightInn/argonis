package inventory

import (
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor/filesystem"

	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gobinary"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gowork"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/vendormodules"
	javaarchive "github.com/google/osv-scalibr/extractor/filesystem/language/java/archive"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/gradlelockfile"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/gradleverificationmetadataxml"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/gradleversioncatalog"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/pomxml"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/bunlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/denojson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/denotssource"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/electronasar"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/vsix"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/condameta"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/ipythoninstall"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pdmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pipfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pyprojecttoml"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/setup"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/setupcfg"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
	"github.com/google/osv-scalibr/extractor/filesystem/os/apk"
	"github.com/google/osv-scalibr/extractor/filesystem/os/chisel"
	"github.com/google/osv-scalibr/extractor/filesystem/os/cos"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	"github.com/google/osv-scalibr/extractor/filesystem/os/flatpak"
	"github.com/google/osv-scalibr/extractor/filesystem/os/freebsd"
	"github.com/google/osv-scalibr/extractor/filesystem/os/homebrew"
	"github.com/google/osv-scalibr/extractor/filesystem/os/kernel/module"
	"github.com/google/osv-scalibr/extractor/filesystem/os/kernel/vmlinuz"
	"github.com/google/osv-scalibr/extractor/filesystem/os/macapps"
	"github.com/google/osv-scalibr/extractor/filesystem/os/macports"
	"github.com/google/osv-scalibr/extractor/filesystem/os/nix"
	"github.com/google/osv-scalibr/extractor/filesystem/os/pacman"
	"github.com/google/osv-scalibr/extractor/filesystem/os/portage"
	"github.com/google/osv-scalibr/extractor/filesystem/os/rpm"
	"github.com/google/osv-scalibr/extractor/filesystem/os/snap"
	"github.com/google/osv-scalibr/extractor/filesystem/os/spack"
)

// newExtractor : le constructeur commun aux extracteurs de SCALIBR.
type newExtractor func(*cpb.PluginConfig) (filesystem.Extractor, error)

// osExtractors : les gestionnaires de paquets système (collection « os » de SCALIBR).
//
// La liste est écrite ici plutôt que tirée de extractor/filesystem/list : ce paquet, comme la
// racine de SCALIBR, importe tous ses détecteurs, enrichisseurs et lecteurs de secrets, soit
// plus de la moitié du binaire pour du code qu'Argonis n'appelle jamais. Sont retirés de la
// collection d'origine ceux que nos capacités désactivent toujours : chocolatey et winget
// (Windows), aspect (Bazel, réservé aux greffons « non sûrs »).
var osExtractors = []newExtractor{
	dpkg.New,
	apk.New,
	rpm.New,
	cos.New,
	snap.New,
	nix.New,
	module.New,
	vmlinuz.New,
	pacman.New,
	portage.New,
	flatpak.New,
	spack.New,
	freebsd.New,
	homebrew.New,
	macapps.New,
	macports.New,
	chisel.New,
}

// langExtractors : les écosystèmes de langage de la collection « default » (Java, JavaScript,
// Python, Go), qui s'ajoutent aux paquets système pour les images.
var langExtractors = []newExtractor{
	gradlelockfile.New,
	gradleverificationmetadataxml.New,
	gradleversioncatalog.New,
	pomxml.New,
	javaarchive.New,
	packagejson.New,
	packagelockjson.New,
	denojson.New,
	denotssource.New,
	pnpmlock.New,
	yarnlock.New,
	bunlock.New,
	electronasar.New,
	vsix.New,
	requirements.New,
	setup.New,
	pipfilelock.New,
	pdmlock.New,
	poetrylock.New,
	pylock.New,
	condameta.New,
	ipythoninstall.New,
	uvlock.New,
	pyprojecttoml.New,
	setupcfg.New,
	wheelegg.New,
	gomod.New,
	gowork.New,
	vendormodules.New,
	gobinary.New,
}
