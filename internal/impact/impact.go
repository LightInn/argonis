// Package impact range une faille dans une catégorie d'impact lisible d'un coup d'œil
// (perte de contrôle, attaque des clients, base de données, interruption de service…)
// et dit où elle en est (alerte, ouverte, patchée). Le classement est une heuristique
// sur le texte de la fiche : il sert à trier et à titrer une alerte, jamais à écarter.
package impact

import (
	"regexp"
	"strings"
)

// Tag est une catégorie d'impact.
type Tag struct {
	Code  string // RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT, VULN
	Label string // explication en français
}

// Les catégories, de la plus grave à la moins grave.
var (
	RCE        = Tag{"RCE", "exécution de code à distance : perte de contrôle du projet"}
	Takeover   = Tag{"TAKEOVER", "prise de contrôle : contournement d'authentification ou élévation de privilèges"}
	Client     = Tag{"CLIENT", "attaque des clients du site (code malveillant, vol de session ou de cryptomonnaie)"}
	DB         = Tag{"DB", "attaque sur la base de données (injection SQL ou NoSQL)"}
	Leak       = Tag{"LEAK", "fuite de données ou de secrets"}
	Corruption = Tag{"CORRUPTION", "corruption : écriture de fichiers ou de mémoire, intégrité des données"}
	Blackout   = Tag{"BLACKOUT", "interruption de service possible (déni de service, plantage)"}
	Other      = Tag{"VULN", "faille sans catégorie d'impact identifiée"}
)

// All liste les catégories, pour la documentation et les tests.
var All = []Tag{RCE, Takeover, Client, DB, Leak, Corruption, Blackout, Other}

type rule struct {
	tag Tag
	re  *regexp.Regexp
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

// L'ordre compte : la première catégorie qui correspond gagne.
var rules = []rule{
	{RCE, re(`remote code execution|\brce\b|arbitrary code|code execution|execute (arbitrary )?(code|commands?)|command injection|os command|shell injection|code injection|insecure deserialization|deserialization of untrusted|unsafe deserialization|template injection`)},
	{DB, re(`sql injection|sqli\b|nosql injection|\bsql\b.{0,30}inject`)},
	{Takeover, re(`privilege escalation|escalat\w+ of privilege|elevation of privilege|authentication bypass|auth(entication|orization)? bypass|bypass (the )?auth|improper authentication|missing authentication|account takeover|hard-?coded (credential|password)|default (credential|password)|sandbox escape|container escape`)},
	{Client, re(`cross-site scripting|\bxss\b|cross-site request forgery|\bcsrf\b|session (hijack|fixation)|clickjacking|open redirect|steal\w*|crypto ?(currency )?(stealer|miner|drainer|wallet)|wallet|drainer|skimmer|malicious (code|package|payload)|supply[- ]chain|embedded malicious|credential harvest`)},
	{Leak, re(`information (disclosure|leak|exposure)|sensitive (information|data)|exposure of|disclos\w+ of|leak\w*|path traversal|directory traversal|arbitrary file read|local file (read|inclusion)|\blfi\b|server-side request forgery|\bssrf\b|\bxxe\b|xml external entit|out-of-bounds read|out of bounds read|timing (attack|side)|side[- ]channel`)},
	{Corruption, re(`arbitrary file (write|overwrite|upload|delet)|file upload|overwrit\w+|memory corruption|heap (buffer )?overflow|stack (buffer )?overflow|buffer overflow|use[- ]after[- ]free|double free|out-of-bounds write|out of bounds write|prototype pollution|tamper\w*|integrity|mass assignment|data corruption|request smuggling|response splitting|header injection|crlf injection`)},
	{Blackout, re(`denial[- ]of[- ]service|\bdos\b|\bddos\b|resource exhaustion|uncontrolled resource|excessive (memory|cpu|resource)|infinite loop|crash|panic|\bhang\b|unbounded|regular expression denial|\bredos\b|memory leak|null pointer|nil pointer|algorithmic complexity|zip bomb|decompression bomb`)},
}

// Classify renvoie la catégorie d'impact d'après l'identifiant, le résumé et la description.
// Un paquet signalé comme malveillant (identifiant MAL-) est toujours une attaque des clients
// ou de la chaîne d'approvisionnement.
func Classify(id, summary, details string) Tag {
	if strings.HasPrefix(strings.ToUpper(id), "MAL-") {
		return Client
	}
	// Le résumé fait foi ; la description sert quand il ne dit rien d'utile. On la limite
	// pour que les liens et exemples d'un long texte ne faussent pas le classement.
	if t, ok := match(summary); ok {
		return t
	}
	if len(details) > 4000 {
		details = details[:4000]
	}
	if t, ok := match(details); ok {
		return t
	}
	return Other
}

func match(s string) (Tag, bool) {
	if s == "" {
		return Other, false
	}
	for _, r := range rules {
		if r.re.MatchString(s) {
			return r.tag, true
		}
	}
	return Other, false
}

// Statuts d'une faille dans une alerte.
const (
	StatusAlert   = "alerte"  // annoncée mais pas (encore) de CVE : avis de sécurité, paquet malveillant
	StatusOpen    = "ouverte" // CVE publiée, pas de correctif
	StatusPatched = "patchée" // un correctif existe
)

// Status dit où en est la faille : fixed est la première version corrigée, ou "".
func Status(cves []string, fixed string) string {
	switch {
	case fixed != "":
		return StatusPatched
	case len(cves) == 0:
		return StatusAlert
	default:
		return StatusOpen
	}
}
