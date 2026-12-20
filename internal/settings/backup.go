package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/LightInn/argonis/internal/store"
)

// Sauvegarde des réglages : de quoi installer un second serveur à l'identique. Les réglages
// ordinaires y sont en clair ; les secrets (jetons, destinations d'alerte) n'y sont que
// chiffrés par age pour des destinataires choisis, et sinon seulement nommés.

// BackupFormat identifie le fichier (et sa version, pour un format futur).
const BackupFormat = "argonis-settings/1"

// Backup est le fichier de sauvegarde.
type Backup struct {
	Format   string            `json:"format"`
	Version  string            `json:"version,omitempty"` // version d'Argonis qui l'a écrit
	At       time.Time         `json:"exported_at"`
	Settings map[string]string `json:"settings"`
	// Secrets : les secrets en JSON, chiffrés par age (armure ASCII). Vide sans destinataire.
	Secrets string `json:"secrets,omitempty"`
	// Omitted : les secrets réglés mais non exportés (sans destinataire), par clé.
	Omitted []string `json:"omitted_secrets,omitempty"`
}

// ErrUnreadable : les réglages enregistrés sont illisibles. Une sauvegarde ne les lit pas
// comme vides (l'export ne dirait rien, l'import les écraserait sans en garder de copie) :
// argonis settings repair les met d'abord de côté.
var ErrUnreadable = errors.New("les réglages enregistrés sont illisibles : sudo argonis settings repair les met de côté dans un fichier, puis recommencez")

// LoadReadable : comme Load, mais des réglages illisibles donnent ErrUnreadable.
func LoadReadable(ctx context.Context, st *store.Store) (Values, error) {
	raw, err := st.Meta(ctx, MetaKey)
	if err != nil {
		return nil, err
	}
	if raw != "" && !json.Valid([]byte(raw)) {
		return nil, ErrUnreadable
	}
	return Parse(raw), nil
}

// Export écrit la sauvegarde des réglages enregistrés. Sans destinataire, les secrets restent
// sur le serveur et sont seulement nommés.
func Export(v Values, version string, now time.Time, recipients ...age.Recipient) ([]byte, error) {
	b := Backup{Format: BackupFormat, Version: version, At: now.UTC().Truncate(time.Second), Settings: map[string]string{}}
	secrets := map[string]string{}
	for _, k := range slices.Sorted(maps.Keys(v)) {
		f, ok := Lookup(k)
		switch {
		case !ok || v[k] == "":
			continue
		case f.Secret:
			secrets[k] = v[k]
		default:
			b.Settings[k] = v[k]
		}
	}
	if len(secrets) > 0 && len(recipients) == 0 {
		b.Omitted = slices.Sorted(maps.Keys(secrets))
	}
	if len(secrets) > 0 && len(recipients) > 0 {
		sealed, err := seal(secrets, recipients)
		if err != nil {
			return nil, err
		}
		b.Secrets = sealed
	}
	out, err := json.MarshalIndent(b, "", "  ")
	return append(out, '\n'), err
}

func seal(secrets map[string]string, recipients []age.Recipient) (string, error) {
	plain, _ := json.Marshal(secrets)
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipients...)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(plain); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// Restore est ce qu'une sauvegarde changera, avant de l'appliquer.
type Restore struct {
	Change Change
	// Unknown : clés inconnues de cette version (sauvegarde plus récente), laissées de côté.
	Unknown []string
	// Sealed : la sauvegarde contient des secrets chiffrés qui n'ont pas été lus (pas de clé).
	Sealed bool
	// Secrets : nombre de secrets restaurés.
	Secrets int
	// Missing : secrets absents de la sauvegarde, à saisir à nouveau (ceux de ce serveur sont gardés).
	Missing []string
}

// ErrNotBackup : le fichier n'est pas une sauvegarde des réglages d'Argonis.
var ErrNotBackup = errors.New("ce fichier n'est pas une sauvegarde des réglages d'Argonis (argonis settings export)")

// ReadBackup lit une sauvegarde. Les identités déchiffrent ses secrets ; sans elles, ils sont
// laissés de côté (Sealed). Le changement remplace les réglages enregistrés par ceux de la
// sauvegarde : un réglage enregistré ici et absent de là revient à la valeur par défaut,
// sauf les secrets que la sauvegarde ne porte pas, gardés.
func ReadBackup(data []byte, cur Values, ids ...age.Identity) (Restore, error) {
	var b Backup
	if err := json.Unmarshal(data, &b); err != nil || !strings.HasPrefix(b.Format, "argonis-settings/") {
		return Restore{}, ErrNotBackup
	}
	if b.Format != BackupFormat {
		return Restore{}, fmt.Errorf("format %s : cette version d'Argonis lit %s, mettez-la à jour", b.Format, BackupFormat)
	}
	r := Restore{Change: Change{Set: map[string]string{}}, Missing: b.Omitted}
	r.take(b.Settings, false)
	switch {
	case b.Secrets == "":
	case len(ids) == 0:
		r.Sealed = true
	default:
		secrets, err := unseal(b.Secrets, ids)
		if err != nil {
			return Restore{}, err
		}
		r.Secrets = r.take(secrets, true)
	}
	for k := range cur {
		f, ok := Lookup(k)
		if _, set := r.Change.Set[k]; set || !ok || f.Secret {
			continue
		}
		r.Change.Clear = append(r.Change.Clear, k)
	}
	slices.Sort(r.Unknown)
	slices.Sort(r.Change.Clear)
	if err := r.invalid(); err != nil {
		return Restore{}, err
	}
	return r, nil
}

// invalid : les valeurs de la sauvegarde passent les mêmes règles qu'une saisie du dashboard
// (un fichier modifié à la main ne doit pas enregistrer des règles de dossier illisibles).
// L'erreur d'un secret ne cite pas sa valeur.
func (r *Restore) invalid() error {
	errs := FieldErrors(r.Change)
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(errs))
	for _, k := range slices.Sorted(maps.Keys(errs)) {
		f, _ := Lookup(k)
		msg := errs[k]
		if f.Secret {
			msg = "valeur refusée"
		}
		msgs = append(msgs, f.Label+" : "+msg)
	}
	return errors.New("sauvegarde refusée, rien n'a été changé. " + strings.Join(msgs, " ; "))
}

// take reprend les réglages connus dont le caractère secret est celui attendu (un secret glissé
// en clair, ou un réglage ordinaire parmi les secrets, est laissé de côté) ; rend leur nombre.
func (r *Restore) take(values map[string]string, secret bool) int {
	n := 0
	for k, v := range values {
		if f, ok := Lookup(k); !ok || f.Secret != secret {
			r.Unknown = append(r.Unknown, k)
			continue
		}
		r.Change.Set[k] = v
		n++
	}
	return n
}

func unseal(sealed string, ids []age.Identity) (map[string]string, error) {
	rd, err := age.Decrypt(armor.NewReader(strings.NewReader(sealed)), ids...)
	if err != nil {
		var none *age.NoIdentityMatchError
		if errors.As(err, &none) {
			return nil, errors.New("cette clé n'ouvre pas les secrets de la sauvegarde : prenez celle affichée à l'export")
		}
		return nil, fmt.Errorf("secrets illisibles : %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(rd, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("secrets illisibles : %w", err)
	}
	var out map[string]string
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("secrets illisibles : %w", err)
	}
	return out, nil
}
