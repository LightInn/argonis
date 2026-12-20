package settings

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// Snapshot renvoie les réglages tels que le collecteur les applique, complétés par ce qui
// vient d'être enregistré. Sans collecteur publié (premier démarrage), les valeurs par
// défaut de fallback servent.
func Snapshot(ctx context.Context, st *store.Store, fallback config.Config) ([]Current, Values, error) {
	stored, err := Load(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	raw, err := st.Meta(ctx, MetaView)
	if err != nil {
		return nil, nil, err
	}
	var pub []Current
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &pub)
	} else {
		pub = View(fallback, Values{})
	}
	return Merge(pub, stored), stored, nil
}

// BaseFromView reconstitue, pour la validation, la configuration de base du collecteur
// à partir de ce qu'il a publié (le dashboard n'a pas accès à son environnement).
func BaseFromView(cur []Current) config.Config {
	c := config.Config{NotifyMin: "urgent", NotifyPatch: true, ScanInterval: time.Hour, MatchInterval: 30 * time.Minute}
	for _, f := range cur {
		if f.Source != sourceEnv {
			continue
		}
		switch f.Key {
		case keyCoolifyURL:
			c.CoolifyURL = f.Value
		case keyCoolifyToken:
			if f.Set {
				c.CoolifyToken = "défini"
			}
		}
	}
	return c
}

// Save applique une modification et renvoie les réglages à jour.
func Save(ctx context.Context, st *store.Store, fallback config.Config, ch Change) ([]Current, error) {
	cur, _, err := Snapshot(ctx, st, fallback)
	if err != nil {
		return nil, err
	}
	if _, err := Apply(ctx, st, BaseFromView(cur), ch); err != nil {
		return cur, err
	}
	cur, _, err = Snapshot(ctx, st, fallback)
	return cur, err
}

// FieldErrors valide chaque valeur à remplacer et rend toutes les erreurs, par clé (une
// saisie refusée à la fois obligerait à corriger un champ par essai).
func FieldErrors(ch Change) map[string]string {
	errs := map[string]string{}
	for k, v := range ch.Set {
		f, ok := Lookup(k)
		if !ok {
			errs[k] = "réglage inconnu"
			continue
		}
		if _, err := Validate(f, v); err != nil {
			errs[k] = err.Error()
		}
	}
	return errs
}

// FromForm traduit un formulaire de groupe en modification : seuls les champs qui
// changent sont enregistrés. Un secret laissé vide reste inchangé ; la case « reset »
// d'un champ le ramène à la valeur du serveur.
func FromForm(cur []Current, form url.Values, group string) Change {
	ch := Change{Set: map[string]string{}}
	reset := map[string]bool{}
	for _, k := range form["reset"] {
		reset[k] = true
	}
	for _, c := range cur {
		if c.Group != group || c.Kind == List {
			continue
		}
		if reset[c.Key] {
			ch.Clear = append(ch.Clear, c.Key)
			continue
		}
		vals, present := form[c.Key]
		if !present {
			continue
		}
		v := strings.TrimSpace(vals[len(vals)-1])
		switch {
		case c.Kind == Secret:
			if v != "" {
				ch.Set[c.Key] = v
			}
		case v == "" && c.Kind != Text:
			ch.Clear = append(ch.Clear, c.Key)
		case v != c.Value:
			ch.Set[c.Key] = v
		}
	}
	return ch
}

// Changelog renvoie les dernières releases connues, la plus récente d'abord.
func Changelog(ctx context.Context, st *store.Store) []update.Note {
	raw, _ := st.Meta(ctx, store.MetaUpdateChangelog)
	var notes []update.Note
	_ = json.Unmarshal([]byte(raw), &notes)
	return notes
}

// TestResult est le résultat du dernier message d'essai.
type TestResult struct {
	At      time.Time `json:"at"`
	Message string    `json:"message"`
	Pending bool      `json:"pending"`
}

// LastTest lit l'état du test d'alerte : en attente, ou résultat du dernier envoi.
func LastTest(ctx context.Context, st *store.Store) TestResult {
	return lastSend(ctx, st, store.MetaNotifyTest, store.MetaNotifyTestRes)
}

// LastReport lit l'état du rapport de la semaine demandé : en attente, ou dernier envoi.
func LastReport(ctx context.Context, st *store.Store) TestResult {
	return lastSend(ctx, st, store.MetaReportRequest, store.MetaReportResult)
}

// HasHooks dit si une destination d'alerte existe.
func HasHooks(cur []Current) bool {
	for _, c := range cur {
		if c.Key == keyWebhooks {
			return len(c.Hosts) > 0
		}
	}
	return false
}

// HasReportHook dit si le rapport de la semaine a une destination : la sienne ou celles des alertes.
func HasReportHook(cur []Current) bool {
	for _, c := range cur {
		if c.Key == keyReportHook && c.Set {
			return true
		}
	}
	return HasHooks(cur)
}

// ErrNoDestination : un envoi demandé sans aucune destination.
var ErrNoDestination = errors.New("aucune destination : ajoutez-en une d'abord")

// RequestReport demande au collecteur d'envoyer le rapport de la semaine tout de suite.
func RequestReport(ctx context.Context, st *store.Store) error {
	return st.SetMeta(ctx, store.MetaReportRequest, time.Now().UTC().Format(time.RFC3339))
}

// lastSend : une demande d'envoi (clé req) et son résultat « date|message » (clé res).
func lastSend(ctx context.Context, st *store.Store, req, res string) TestResult {
	var r TestResult
	if v, _ := st.Meta(ctx, req); v != "" {
		r.Pending = true
	}
	if raw, _ := st.Meta(ctx, res); raw != "" {
		at, msg, _ := strings.Cut(raw, "|")
		r.At, _ = time.Parse(time.RFC3339, at)
		r.Message = msg
	}
	return r
}

// RequestTest demande au collecteur d'envoyer un message d'essai.
func RequestTest(ctx context.Context, st *store.Store) error {
	return st.SetMeta(ctx, store.MetaNotifyTest, time.Now().UTC().Format(time.RFC3339))
}

// RequestConnectorTest demande au collecteur de tester le connecteur de dépôts.
func RequestConnectorTest(ctx context.Context, st *store.Store) error {
	// à la nanoseconde : le collecteur attend d'avoir relu les réglages enregistrés avant la demande
	return st.SetMeta(ctx, store.MetaConnTest, time.Now().UTC().Format(time.RFC3339Nano))
}

// LastConnectorTest lit le résultat du dernier test du connecteur (Pending : en attente).
func LastConnectorTest(ctx context.Context, st *store.Store) store.ConnectorTest {
	r := store.ConnectorTest{Repos: []store.ConnectorRepo{}}
	if raw, _ := st.Meta(ctx, store.MetaConnTestRes); raw != "" {
		_ = json.Unmarshal([]byte(raw), &r)
		if r.Repos == nil {
			r.Repos = []store.ConnectorRepo{}
		}
	}
	if req, _ := st.Meta(ctx, store.MetaConnTest); req != "" {
		r.Pending = true
	}
	return r
}

// PRSync : l'état de la dernière lecture des PR de Renovate (message vide : tout va bien).
type PRSync struct {
	At      string `json:"at"`
	Message string `json:"message"`
}

// LastPRSync lit la date et le message de la dernière synchronisation des PR.
func LastPRSync(ctx context.Context, st *store.Store) PRSync {
	at, _ := st.Meta(ctx, store.MetaPRSyncedAt)
	msg, _ := st.Meta(ctx, store.MetaPRMessage)
	return PRSync{At: at, Message: msg}
}
