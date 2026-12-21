package setup

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/huh/v2"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/link"
)

// ErrAborted est renvoyé quand l'utilisateur quitte l'assistant (Échap, Ctrl+C).
var ErrAborted = errors.New("installation annulée, rien n'a été modifié")

// Wizard pose les questions d'installation dans le terminal.
type Wizard struct {
	In    io.Reader
	Out   io.Writer
	D     Detected
	Check func(ctx context.Context, url, token string) error // vérification Coolify
	Test  func(ctx context.Context, hook string) error       // message de test d'alerte
}

func (w Wizard) run(ctx context.Context, fields ...huh.Field) error {
	f := huh.NewForm(huh.NewGroup(fields...)).
		WithTheme(huh.ThemeFunc(huh.ThemeCharm)).
		WithShowHelp(true).
		WithKeyMap(frenchKeys()).
		WithInput(w.In).
		WithOutput(w.Out)
	if err := f.RunWithContext(ctx); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return ErrAborted
		}
		return err
	}
	return nil
}

// frenchKeys traduit l'aide affichée en bas de l'écran et fait quitter avec Échap.
func frenchKeys() *huh.KeyMap {
	k := huh.NewDefaultKeyMap()
	k.Quit = key.NewBinding(key.WithKeys("ctrl+c", "esc"), key.WithHelp("échap", "quitter"))
	k.Select.Up.SetHelp("↑", "monter")
	k.Select.Down.SetHelp("↓", "descendre")
	k.Select.Next.SetHelp("entrée", "choisir")
	k.Select.Submit.SetHelp("entrée", "valider")
	k.Select.Prev.SetEnabled(false)
	k.Select.Filter.SetEnabled(false)
	k.Input.Next.SetHelp("entrée", "valider")
	k.Input.Submit.SetHelp("entrée", "valider")
	k.Input.Prev.SetEnabled(false)
	k.Input.AcceptSuggestion.SetEnabled(false)
	return k
}

func (w Wizard) choose(ctx context.Context, title, desc string, value *string, opts ...huh.Option[string]) error {
	if err := w.run(ctx, huh.NewSelect[string]().Title(title).Description(desc).Options(opts...).Value(value)); err != nil {
		return err
	}
	for _, o := range opts {
		if o.Value == *value {
			answer := o.Key
			if i := strings.IndexAny(answer, ":,("); i > 0 {
				answer = strings.TrimSpace(answer[:i])
			}
			w.done(title, answer)
		}
	}
	return nil
}

// recap donne le libellé court de chaque question dans la liste des réponses.
var recap = map[string]string{ //nolint:gosec // G101 : libellés de questions, aucun secret
	"Quel rôle pour cette machine ?":          "Rôle",
	"Nom de cette machine dans le dashboard":  "Nom",
	"Relier Argonis à Coolify ?":              labelCoolify,
	"Adresse de Coolify":                      "Adresse de Coolify",
	"Jeton d'API Coolify":                     "Jeton Coolify",
	"Accès au dashboard":                      "Dashboard",
	"Mot de passe du dashboard":               "Mot de passe",
	"Ouvrir d'autres accès ?":                 "Autres accès",
	"Lire les conteneurs Docker ?":            "Docker",
	"Adresse de cette machine vue des autres": "Adresse",
	"Adresse (IP ou nom de domaine)":          "Adresse",
	"Jeton d'ajout":                           "Jeton d'ajout",
	"Adresse du principal":                    "Principal",
	labelCoolify:                              labelCoolify,
}

// done garde à l'écran la réponse donnée, l'assistant effaçant chaque question.
func (w Wizard) done(title, answer string) {
	label, ok := recap[title]
	if !ok {
		return
	}
	_, _ = fmt.Fprintf(w.Out, "  \x1b[32m✓\x1b[0m %-20s \x1b[1m%s\x1b[0m\n", label, answer)
}

func (w Wizard) input(ctx context.Context, in *huh.Input, title string, value *string, secret bool) error {
	in.Title(title).Value(value)
	if secret {
		in.EchoMode(huh.EchoModePassword)
	}
	if err := w.run(ctx, in); err != nil {
		return err
	}
	*value = strings.TrimSpace(*value)
	shown := *value
	if secret {
		shown = "••••••••"
	}
	w.done(title, shown)
	return nil
}

func (w Wizard) yesNo(ctx context.Context, title, desc string, value *bool, yes, no string) error {
	v := answerNo
	if *value {
		v = answerYes
	}
	if err := w.choose(ctx, title, desc, &v, huh.NewOption(yes, answerYes), huh.NewOption(no, answerNo)); err != nil {
		return err
	}
	*value = v == answerYes
	return nil
}

// Ask remplit le plan. Rien n'est écrit sur la machine.
func (w Wizard) Ask(ctx context.Context, p *Plan) error {
	_, _ = fmt.Fprintln(w.Out, "\n  Argonis : installation\n  Flèches pour choisir, Entrée pour valider, Échap pour quitter sans rien modifier.")

	p.Docker = DockerMode(w.D.Current)
	if w.D.Existing != "" {
		if keep, err := w.askKeep(ctx, p); err != nil || keep {
			return err
		}
	}
	if err := w.askIdentity(ctx, p); err != nil {
		return err
	}
	if p.Docker == dockerOff {
		if err := w.askDocker(ctx, p); err != nil {
			return err
		}
	}
	if p.Role == Secondary {
		if err := w.askJoin(ctx, p); err != nil {
			return err
		}
	} else if err := w.askPrimary(ctx, p); err != nil {
		return err
	}
	return w.confirm(ctx, *p)
}

// askKeep : Argonis est déjà installé ; keep dit qu'on le met à jour en gardant tout. Docker
// arrivé après une installation qui l'avait coupé est alors signalé, et sa lecture proposée.
func (w Wizard) askKeep(ctx context.Context, p *Plan) (keep bool, err error) {
	if keep, err = w.askExisting(ctx, p); err != nil || !keep {
		return keep, err
	}
	if p.Docker == dockerOff && w.D.Docker {
		return true, w.askDocker(ctx, p)
	}
	return true, nil
}

// askExisting : Argonis est déjà installé. keep dit qu'on le met à jour en gardant tout.
func (w Wizard) askExisting(ctx context.Context, p *Plan) (keep bool, err error) {
	role := "principal"
	if w.D.Existing == Secondary {
		role = "secondaire"
	}
	action := choiceKeep
	if err := w.choose(ctx, "Argonis est déjà installé ici ("+role+").", "Que voulez-vous faire ?", &action,
		huh.NewOption("Mettre à jour, en gardant la configuration", choiceKeep),
		huh.NewOption("Reconfigurer (l'ancienne configuration est gardée en .bak)", "reconfigure"),
		huh.NewOption("Quitter", "quit")); err != nil {
		return false, err
	}
	switch action {
	case "quit":
		return false, ErrAborted
	case choiceKeep:
		p.Role, p.Keep = w.D.Existing, true
		return true, nil
	}
	return false, nil
}

// DockerMode : la valeur d'ARGONIS_DOCKER à écrire : celle en place, sinon auto (Docker lu dès
// qu'il est là, même installé après Argonis).
func DockerMode(cur map[string]string) string {
	if v := config.Mode(cur[envDocker]); v == "true" || v == dockerOff || v == dockerAuto {
		return v
	}
	return dockerAuto
}

// askDocker : la configuration coupe Docker (ARGONIS_DOCKER=false, souvent posé par un
// assistant plus ancien quand Docker manquait). Le choix est montré, jamais changé sans
// réponse ; Entrée le garde, sauf quand Docker tourne ici.
func (w Wizard) askDocker(ctx context.Context, p *Plan) error {
	desc := "La configuration coupe Docker (ARGONIS_DOCKER=false), sans doute parce qu'il manquait à l'installation. En auto, ses conteneurs sont lus dès qu'il est installé."
	mode := dockerOff
	if w.D.Docker {
		desc = fmt.Sprintf("Docker tourne ici (%d %s), mais la configuration le coupe (ARGONIS_DOCKER=false) : ses conteneurs ne sont pas analysés.",
			w.D.Containers, plural(w.D.Containers, "conteneur", "conteneurs"))
		mode = dockerAuto
	}
	if err := w.choose(ctx, "Lire les conteneurs Docker ?", desc, &mode,
		huh.NewOption("Oui, dès que Docker est là (auto)", dockerAuto),
		huh.NewOption("Non, jamais (garder ARGONIS_DOCKER=false)", dockerOff)); err != nil {
		return err
	}
	p.Docker, p.DockerSet = mode, true // « non » réécrit false : rien ne change
	return nil
}

func plural(n int, one, many string) string {
	if n > 1 {
		return many
	}
	return one
}

// askIdentity demande le rôle de la machine et son nom dans le dashboard.
func (w Wizard) askIdentity(ctx context.Context, p *Plan) error {
	cur := w.D.Current
	p.Role = Primary
	if w.D.Existing == Secondary || cur["ARGONIS_PRIMARY_URL"] != "" {
		p.Role = Secondary
	}
	if err := w.choose(ctx, "Quel rôle pour cette machine ?",
		"Le principal garde la base et le dashboard. Un secondaire envoie son inventaire au principal.", &p.Role,
		huh.NewOption("Principal : dashboard, base et collecteur (première machine)", Primary),
		huh.NewOption("Secondaire : rejoindre un principal existant", Secondary)); err != nil {
		return err
	}

	// Le nom de la machine : son nom d'hôte, sans question tant qu'il convient (il se lit
	// dans le dashboard ; sudo argonis setup le change).
	p.NodeName = first(cur["ARGONIS_NODE_NAME"], w.D.Hostname)
	if ValidNodeName(p.NodeName) {
		w.done("Nom de cette machine dans le dashboard", p.NodeName)
		return nil
	}
	return w.input(ctx, huh.NewInput().Validate(func(s string) error {
		if !ValidNodeName(strings.TrimSpace(s)) {
			return errors.New("lettres, chiffres, . _ - uniquement (64 caractères au plus)")
		}
		return nil
	}), "Nom de cette machine dans le dashboard", &p.NodeName, false)
}

func (w Wizard) askJoin(ctx context.Context, p *Plan) error {
	if err := w.input(ctx, huh.NewInput().
		Description("Sur le principal : bouton « Ajouter une machine » du dashboard, ou sudo argonis token.").
		Placeholder("argonis1.…").Validate(func(s string) error {
		_, err := link.ParseToken(s)
		return err
	}), "Jeton d'ajout", &p.JoinToken, true); err != nil {
		return err
	}
	if TokenURL(p.JoinToken) != "" {
		return nil
	}
	p.JoinURL = w.D.Current["ARGONIS_PRIMARY_URL"]
	return w.input(ctx, huh.NewInput().
		Description("Ce jeton ne la contient pas. Exemple : https://vps1.exemple.org:8485").
		Validate(func(s string) error {
			if !strings.HasPrefix(strings.TrimSpace(s), "https://") {
				return errors.New("l'adresse doit commencer par https://")
			}
			return nil
		}), "Adresse du principal", &p.JoinURL, false)
}

func (w Wizard) askPrimary(ctx context.Context, p *Plan) error {
	cur := w.D.Current
	if err := w.askCoolify(ctx, p); err != nil {
		return err
	}

	if err := w.askDashboard(ctx, p); err != nil {
		return err
	}
	if err := w.askAlerts(ctx, p); err != nil {
		return err
	}

	// Cluster et application desktop : une seule question, « non » par défaut (le dashboard
	// propose l'ajout d'une machine et l'appairage plus tard).
	const both = "both"
	open := "none"
	switch ingest, api := cur["ARGONIS_INGEST_LISTEN"] != "", cur["ARGONIS_API_LISTEN"] != ""; {
	case ingest && api:
		open = both
	case ingest:
		open = "ingest"
	case api:
		open = "api"
	}
	if err := w.choose(ctx, "Ouvrir d'autres accès ?",
		"Secondaires : port "+IngestPort+" (TLS 1.3, certificat épinglé). Application desktop : port "+APIPort+" (lecture seule, appairage par QR code).", &open,
		huh.NewOption("Non, pas pour l'instant (recommandé)", "none"),
		huh.NewOption("Accueillir d'autres machines (secondaires)", "ingest"),
		huh.NewOption("Application desktop", "api"),
		huh.NewOption("Les deux", both)); err != nil {
		return err
	}
	p.Ingest, p.API = open == "ingest" || open == both, open == "api" || open == both
	if p.Ingest || p.API {
		return w.askAddress(ctx, p)
	}
	return nil
}

// Accès au dashboard proposés par l'assistant.
const (
	accessLocal   = "local"
	accessProxy   = "proxy"
	accessNetwork = "network"
)

// currentAccess : l'accès de la configuration en place ; local sur une installation neuve.
func currentAccess(cur map[string]string) string {
	switch l := cur["ARGONIS_LISTEN"]; {
	case cur["ARGONIS_DASHBOARD_URL"] != "" && (l == "" || !strings.HasPrefix(l, "0.0.0.0:")):
		return accessProxy
	case l != "" && !strings.HasPrefix(l, "127.0.0.1:"):
		return accessNetwork
	}
	return accessLocal
}

// askDashboard demande comment joindre le dashboard : tunnel SSH, proxy HTTPS avec un domaine,
// ou réseau en clair avec un mot de passe.
func (w Wizard) askDashboard(ctx context.Context, p *Plan) error {
	access := currentAccess(w.D.Current)
	if err := w.choose(ctx, "Accès au dashboard",
		"Les passkeys demandent HTTPS ou localhost. En HTTP sur le réseau, le mot de passe passe en clair.", &access,
		huh.NewOption("Local uniquement, par tunnel SSH (recommandé)", accessLocal),
		huh.NewOption("Derrière un proxy HTTPS avec un domaine (Caddy, Coolify)", accessProxy),
		huh.NewOption("Sur le réseau en HTTP, avec mot de passe (déconseillé : en clair, sans passkey)", accessNetwork)); err != nil {
		return err
	}
	if access == accessProxy {
		domain := strings.TrimPrefix(w.D.Current["ARGONIS_DASHBOARD_URL"], "https://")
		if err := w.input(ctx, huh.NewInput().Placeholder("argonis.exemple.fr").Validate(validDomain),
			"Domaine du dashboard", &domain, false); err != nil {
			return err
		}
		proxyPlan(p, domain, w.D.CoolifyURL != "")
		return nil
	}
	// L'adresse du dashboard sert aussi aux liens des alertes : gardée telle quelle.
	p.DashboardURL, p.Trusted = w.D.Current["ARGONIS_DASHBOARD_URL"], w.D.Current["ARGONIS_TRUSTED_PROXIES"]
	if access == accessNetwork {
		p.Listen = "0.0.0.0:" + DashboardPort
		return w.askPassword(ctx, p)
	}
	p.Listen = "127.0.0.1:" + DashboardPort
	return nil
}

// proxyPlan règle l'écoute pour un proxy HTTPS : sur la machine (Caddy), le dashboard n'écoute
// qu'en local ; avec Coolify, son proxy Traefik tourne dans Docker et le joint par l'adresse de
// l'hôte sur le réseau Docker, jamais joignable depuis Internet.
func proxyPlan(p *Plan, domain string, coolify bool) {
	p.DashboardURL = "https://" + strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(domain), "https://"), "/")
	p.Listen, p.Trusted = "127.0.0.1:"+DashboardPort, ""
	if coolify {
		p.Listen, p.Trusted = DockerHost+":"+DashboardPort, "172.16.0.0/12"
	}
}

// DockerHost : l'adresse de l'hôte sur le réseau Docker par défaut (host.docker.internal).
const DockerHost = "172.17.0.1"

// validDomain : un nom de domaine, sans schéma ni chemin ; une adresse IP ne porte pas de passkey.
func validDomain(s string) error {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "https://"), "/")
	if s == "" || strings.ContainsAny(s, "/: \"'") || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return errors.New("un nom de domaine (argonis.exemple.fr), pas une adresse IP")
	}
	return nil
}

// askPassword : garder le mot de passe actuel, en générer un ou choisir le sien.
func (w Wizard) askPassword(ctx context.Context, p *Plan) error {
	current := w.D.Current["ARGONIS_PASSWORD"]
	how := "generate"
	opts := []huh.Option[string]{
		huh.NewOption("En générer un (affiché à la fin)", "generate"),
		huh.NewOption("Choisir le mien", "own"),
	}
	if current != "" {
		how = choiceKeep
		opts = append([]huh.Option[string]{huh.NewOption("Garder le mot de passe actuel", choiceKeep)}, opts...)
	}
	if err := w.choose(ctx, "Mot de passe du dashboard", "Utilisateur : argonis", &how, opts...); err != nil {
		return err
	}
	switch how {
	case choiceKeep:
		p.Password = current
		return nil
	case "generate":
		p.Password = GeneratePassword()
		return nil
	}
	return w.input(ctx, huh.NewInput().Validate(func(s string) error {
		if len(s) < 12 {
			return errors.New("12 caractères au moins")
		}
		if strings.ContainsAny(s, "\n\r\"' ") {
			return errors.New("ni espace ni guillemet")
		}
		return nil
	}), "Mot de passe", &p.Password, true)
}

func (w Wizard) askAlerts(ctx context.Context, p *Plan) error {
	cur := w.D.Current
	kind := choiceNone
	if cur["ARGONIS_WEBHOOKS"] != "" {
		kind = choiceKeep
	}
	opts := []huh.Option[string]{
		huh.NewOption("Discord", "discord"),
		huh.NewOption("Slack", "slack"),
		huh.NewOption("ntfy (notification sur le téléphone)", "ntfy"),
		huh.NewOption("Autre webhook (JSON)", "json"),
		huh.NewOption("Non, je regarderai le dashboard", choiceNone),
	}
	if kind == choiceKeep {
		opts = append([]huh.Option[string]{huh.NewOption("Garder les alertes actuelles", choiceKeep)}, opts...)
	}
	if err := w.choose(ctx, "Recevoir des alertes ?",
		"Un message quand une faille urgente apparaît (exploitée, exposée, grave). Une seule fois par faille.", &kind, opts...); err != nil {
		return err
	}
	switch kind {
	case choiceNone:
		return nil
	case choiceKeep:
		p.Webhooks, p.NotifyMin = cur["ARGONIS_WEBHOOKS"], cur["ARGONIS_NOTIFY_MIN"]
		return nil
	}
	hook, err := w.askHook(ctx, kind)
	if err != nil || hook == "" {
		return err
	}
	p.Webhooks = hook
	// Le seuil reste « urgent » : il se règle dans le dashboard (Paramètres, Alertes).
	p.NotifyMin = first(cur["ARGONIS_NOTIFY_MIN"], "urgent")
	return nil
}

// hookHelp dit où trouver l'adresse du webhook, par type de destination.
var hookHelp = map[string]string{
	"discord": "Salon Discord > Modifier > Intégrations > Webhooks > Copier l'URL.",
	"slack":   "api.slack.com/apps > Incoming Webhooks > Copier l'URL.",
	"ntfy":    "Adresse du sujet, ex. https://ntfy.sh/un-nom-difficile-a-deviner (abonnez-vous dans l'appli ntfy).",
	"json":    "Reçoit un POST JSON {title, text, findings[…]}.",
}

// askHook demande l'adresse du webhook et envoie un message de test, jusqu'à ce qu'il
// parte ou que l'utilisateur garde l'adresse quand même. Vide : pas d'alertes.
func (w Wizard) askHook(ctx context.Context, kind string) (string, error) {
	for {
		var hook string
		if err := w.input(ctx, huh.NewInput().Description(hookHelp[kind]).Placeholder("https://…").Validate(validWebhook),
			"Adresse du webhook", &hook, true); err != nil {
			return "", err
		}
		hook = kind + ":" + hook
		if w.Test == nil {
			return hook, nil
		}
		err := w.Test(ctx, hook)
		if err == nil {
			w.done("Alertes", "message de test envoyé, vérifiez qu'il est arrivé")
			return hook, nil
		}
		next := "retry"
		if err := w.choose(ctx, "Message de test non envoyé", err.Error(), &next,
			huh.NewOption("Ressaisir l'adresse", "retry"),
			huh.NewOption("Garder quand même", choiceKeep),
			huh.NewOption("Pas d'alertes", choiceNone)); err != nil {
			return "", err
		}
		switch next {
		case choiceKeep:
			return hook, nil
		case choiceNone:
			return "", nil
		}
	}
}

func validWebhook(s string) error {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
		return errors.New("adresse http(s) attendue")
	}
	if strings.ContainsAny(s, " \"'") {
		return errors.New("sans espace ni guillemet")
	}
	return nil
}

func (w Wizard) askCoolify(ctx context.Context, p *Plan) error {
	cur := w.D.Current
	mode := choiceNone
	var opts []huh.Option[string]
	if w.D.CoolifyURL != "" {
		mode = "detected"
		opts = append(opts, huh.NewOption("Oui, Coolify détecté sur "+w.D.CoolifyURL, "detected"))
	}
	if cur["ARGONIS_COOLIFY_URL"] != "" && cur["ARGONIS_COOLIFY_URL"] != w.D.CoolifyURL {
		mode = "current"
		opts = append([]huh.Option[string]{huh.NewOption("Oui, garder "+cur["ARGONIS_COOLIFY_URL"], "current")}, opts...)
	}
	if len(opts) == 0 {
		// Pas de Coolify sur cette machine : rien à demander (un Coolify distant se relie
		// dans le dashboard, Réglages › Connecteurs).
		return nil
	}
	opts = append(opts, huh.NewOption("Oui, saisir son adresse", "other"), huh.NewOption("Non, pas de Coolify", choiceNone))
	if err := w.choose(ctx, "Relier Argonis à Coolify ?",
		"Les failles sont alors rangées par application, projet et environnement Coolify.", &mode, opts...); err != nil {
		return err
	}
	switch mode {
	case choiceNone:
		return nil
	case "detected":
		p.CoolifyURL = w.D.CoolifyURL
	case "current":
		p.CoolifyURL = cur["ARGONIS_COOLIFY_URL"]
	default:
		p.CoolifyURL = "http://127.0.0.1:8000"
		if err := w.input(ctx, huh.NewInput().Validate(validCoolifyURL), "Adresse de Coolify", &p.CoolifyURL, false); err != nil {
			return err
		}
	}
	p.CoolifyURL = strings.TrimRight(strings.TrimSpace(p.CoolifyURL), "/")
	p.CoolifyToken = cur["ARGONIS_COOLIFY_TOKEN"]
	return w.askCoolifyToken(ctx, p)
}

// askCoolifyToken demande le jeton d'API et le vérifie auprès de Coolify, jusqu'à ce qu'il
// soit accepté ou que l'utilisateur passe outre.
func (w Wizard) askCoolifyToken(ctx context.Context, p *Plan) error {
	for {
		if err := w.input(ctx, huh.NewInput().
			Description("Coolify > Keys & Tokens > API tokens, permission « read » suffit. Il reste sur cette machine (fichier 0600).").
			Validate(func(s string) error {
				if strings.TrimSpace(s) == "" {
					return errors.New("collez le jeton")
				}
				return nil
			}), "Jeton d'API Coolify", &p.CoolifyToken, true); err != nil {
			return err
		}
		if w.Check == nil {
			return nil
		}
		err := w.Check(ctx, p.CoolifyURL, p.CoolifyToken)
		if err == nil {
			w.done(labelCoolify, "connecté, jeton accepté")
			return nil
		}
		next := "retry"
		if err := w.choose(ctx, "Vérification de Coolify impossible", err.Error(), &next,
			huh.NewOption("Ressaisir le jeton", "retry"),
			huh.NewOption("Garder quand même", choiceKeep),
			huh.NewOption("Continuer sans Coolify", choiceNone)); err != nil {
			return err
		}
		switch next {
		case choiceKeep:
			return nil
		case choiceNone:
			p.CoolifyURL, p.CoolifyToken = "", ""
			return nil
		}
		p.CoolifyToken = ""
	}
}

func validCoolifyURL(s string) error {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return errors.New("l'adresse doit commencer par http:// ou https://")
	}
	return nil
}

func (w Wizard) askAddress(ctx context.Context, p *Plan) error {
	cur := w.D.Current["ARGONIS_PUBLIC_URL"]
	if cur == "" {
		cur = w.D.Current["ARGONIS_API_URL"]
	}
	if cur != "" {
		cur = strings.TrimPrefix(cur, "https://")
		if i := strings.LastIndex(cur, ":"); i > 0 {
			cur = strings.Trim(cur[:i], "[]")
		}
	}
	var opts []huh.Option[string]
	seen := map[string]bool{}
	for _, a := range append([]string{cur}, w.D.Addresses...) {
		if a != "" && !seen[a] {
			seen[a] = true
			opts = append(opts, huh.NewOption(a, a))
		}
	}
	opts = append(opts, huh.NewOption("Autre (nom de domaine…)", ""))
	p.Address = cur
	if p.Address == "" && len(w.D.Addresses) > 0 {
		p.Address = w.D.Addresses[0]
	}
	if err := w.choose(ctx, "Adresse de cette machine vue des autres",
		"Mise dans le jeton d'ajout et le QR code. Pensez au pare-feu : ports "+IngestPort+" et "+APIPort+".",
		&p.Address, opts...); err != nil {
		return err
	}
	if p.Address != "" {
		return nil
	}
	return w.input(ctx, huh.NewInput().Placeholder("vps1.exemple.org").Validate(func(s string) error {
		s = strings.TrimSpace(s)
		if s == "" || strings.ContainsAny(s, "/ \"'") {
			return errors.New("une IP ou un nom, sans https:// ni port")
		}
		return nil
	}), "Adresse (IP ou nom de domaine)", &p.Address, false)
}

func (w Wizard) confirm(ctx context.Context, p Plan) error {
	ok := true
	if err := w.yesNo(ctx, "Récapitulatif", Summary(p, w.D), &ok, "Installer", "Annuler"); err != nil {
		return err
	}
	if !ok {
		return ErrAborted
	}
	return nil
}

// Summary résume le plan avant installation.
func Summary(p Plan, d Detected) string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-22s %s\n", k, v) }
	if p.Role == Secondary {
		line("Rôle", "secondaire")
		line("Machine", p.NodeName)
		line("Principal", first(p.JoinURL, TokenURL(p.JoinToken)))
	} else {
		line("Rôle", "principal")
		line("Machine", p.NodeName)
		line(labelCoolify, first(p.CoolifyURL, answerNo))
		dash := "local (tunnel SSH), port " + DashboardPort
		switch {
		case p.DashboardURL != "" && !strings.HasPrefix(p.Listen, "0.0.0.0:"):
			dash = p.DashboardURL + " (proxy HTTPS, écoute " + p.Listen + ")"
		case !strings.HasPrefix(p.Listen, "127.0.0.1:"):
			dash = "réseau en HTTP, port " + DashboardPort + ", mot de passe (en clair)"
		}
		line("Dashboard", dash)
		alerts := answerNo
		if p.Webhooks != "" {
			kind, _, _ := strings.Cut(p.Webhooks, ":")
			alerts = kind + ", priorité " + first(p.NotifyMin, "urgent") + " et plus"
		}
		line("Alertes", alerts)
		line("Secondaires", yes(p.Ingest, p.PublicURL()))
		line("Application desktop", yes(p.API, p.APIURL()))
	}
	line("Docker", dockerLine(p, d))
	return strings.TrimRight(b.String(), "\n")
}

// dockerLine : ce que deviennent les conteneurs Docker avec ce plan.
func dockerLine(p Plan, d Detected) string {
	switch {
	case p.Docker == dockerOff:
		return "non lu (ARGONIS_DOCKER=false)"
	case d.Docker:
		return fmt.Sprintf("oui, %d %s", d.Containers, plural(d.Containers, "conteneur", "conteneurs"))
	case p.Docker == "true":
		return "exigé, mais absent pour l'instant"
	}
	return "absent pour l'instant : lu dès qu'il sera installé"
}

func yes(on bool, detail string) string {
	if on {
		return "oui, " + detail
	}
	return answerNo
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// GeneratePassword renvoie un mot de passe aléatoire de 24 caractères.
func GeneratePassword() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Defaults remplit un plan sans questions (installation non interactive).
func Defaults(d Detected, role string) Plan {
	cur := d.Current
	p := Plan{
		Role:         role,
		NodeName:     first(cur["ARGONIS_NODE_NAME"], d.Hostname),
		Docker:       DockerMode(cur),
		Listen:       first(cur["ARGONIS_LISTEN"], "127.0.0.1:"+DashboardPort),
		Password:     cur["ARGONIS_PASSWORD"],
		Trusted:      cur["ARGONIS_TRUSTED_PROXIES"],
		DashboardURL: cur["ARGONIS_DASHBOARD_URL"],
		CoolifyURL:   cur["ARGONIS_COOLIFY_URL"],
	}
	p.CoolifyToken = cur["ARGONIS_COOLIFY_TOKEN"]
	if p.CoolifyToken == "" {
		p.CoolifyURL = ""
	}
	p.Webhooks, p.NotifyMin = cur["ARGONIS_WEBHOOKS"], cur["ARGONIS_NOTIFY_MIN"]
	return p
}

// Littéraux du paquet, nommés une fois.
const (
	choiceKeep   = "keep"           // garder ce qui est installé ou configuré
	choiceNone   = "none"           // aucune (alertes, connecteur)
	answerYes    = "oui"            // réponse affichée « oui »
	answerNo     = "non"            // réponse affichée « non »
	labelCoolify = "Coolify"        // libellé du connecteur Coolify
	envDocker    = "ARGONIS_DOCKER" // variable qui active Docker
	dockerAuto   = "auto"           // Docker lu dès qu'il est là
	dockerOff    = "false"          // Docker jamais lu
	envFileMain  = "argonis.env"    // fichier de configuration commun
)
