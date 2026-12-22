package intrusion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Bornes des lectures d'un contrôle.
const (
	MaxFile = 1 << 20   // taille maximale lue pour un fichier
	MaxTail = 256 << 10 // fin de journal lue
	// MaxJournal : sortie de journalctl lue au plus (JSON, plus bavard que le texte).
	MaxJournal = 1 << 20
	// MaxEntries : un dossier suivi qui en compte plus est refusé (contrôle impossible) plutôt
	// que lu à 50 fichiers par seconde pendant des heures.
	MaxEntries = 2000
)

// FileStamp est ce que l'on retient d'un fichier suivi pour ne pas le relire s'il n'a pas bougé.
type FileStamp struct {
	Fingerprint string
	Size        int64
	ModTime     time.Time
}

// FileCache : clé = chemin.
type FileCache map[string]FileStamp

// Env est ce qu'un contrôle a le droit d'utiliser : lectures bornées, limitées en débit, comptées.
type Env struct {
	r             Reader
	cache         FileCache
	th            *Throttle
	files, nbytes int64
	classify      bool // dire l'origine des fichiers (référence à relire)
	// classifyChanged : la référence validée, dire l'origine des seuls fichiers qui ont
	// changé depuis (ou qu'elle n'a pas) : le paquet qui les livre explique un écart.
	classifyChanged bool
	pkgs            *pkgIndex // base de paquets, lue au premier besoin
	quiet           func(context.Context) error
}

// WaitQuiet règle ce qu'attend une lecture coûteuse (journalctl) avant de partir : le
// collecteur y attend la fin d'une analyse d'images, qui prendrait au passage, à sa priorité
// minimale, le CPU et le disque dont il a besoin. f rend une erreur pour arrêter (contexte).
func (e *Env) WaitQuiet(f func(context.Context) error) { e.quiet = f }

// NewEnv prépare les lectures d'un passage : r lit la machine, cache évite de relire un
// fichier qui n'a pas bougé, t limite le débit.
func NewEnv(r Reader, cache FileCache, t *Throttle) *Env {
	return &Env{r: r, cache: cache, th: t}
}

// Classify demande de dire, pour chaque fichier suivi, s'il est livré tel quel par un paquet
// (Observation.Expected). Cela coûte la lecture de la base de paquets : le collecteur ne le
// demande que tant que la référence de la machine attend d'être validée.
func (e *Env) Classify(on bool) { e.classify = on }

// ClassifyChanged demande de dire l'origine des seuls fichiers qui ont changé depuis la
// référence validée (cache) ou qu'elle n'a pas : la base de paquets n'est lue que si
// quelque chose a changé.
func (e *Env) ClassifyChanged(on bool) { e.classifyChanged = on }

// Clock est l'horloge du limiteur.
func (e *Env) Clock() Clock { return e.th.Clock() }

// Counters : fichiers ouverts et octets lus depuis la création de l'Env.
func (e *Env) Counters() (files, bytes int64) { return e.files, e.nbytes }

// Stat décrit un fichier, au rythme du limiteur.
func (e *Env) Stat(ctx context.Context, path string) (FileInfo, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return FileInfo{}, err
	}
	return e.r.Stat(ctx, path)
}

func (e *Env) Read(ctx context.Context, path string) ([]byte, error) {
	return e.ReadMax(ctx, path, MaxFile)
}

// ReadMax lit un fichier d'au plus limit octets (une base de paquets dépasse MaxFile).
func (e *Env) ReadMax(ctx context.Context, path string, limit int64) ([]byte, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	e.files++
	b, err := e.r.Read(ctx, path, limit)
	if errors.Is(err, ErrTooLarge) {
		e.nbytes += limit + 1 // le lecteur a lu au plus limit+1 octets
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	e.nbytes += int64(len(b))
	if err := e.th.WaitBytes(ctx, len(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// Tail lit la fin d'un journal ; à défaut, le fichier entier s'il tient dans MaxFile.
func (e *Env) Tail(ctx context.Context, path string) ([]byte, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	e.files++
	b, err := e.r.Tail(ctx, path, MaxTail)
	if errors.Is(err, ErrUnsupported) {
		e.files--
		return e.Read(ctx, path)
	}
	if err != nil {
		return nil, err
	}
	e.nbytes += int64(len(b))
	return b, e.th.WaitBytes(ctx, len(b))
}

// Journal lit les entrées les plus récentes du journal de systemd pour ces unités, si le
// lecteur le sait (JournalReader) ; sinon ErrUnsupported.
func (e *Env) Journal(ctx context.Context, q JournalQuery) ([]byte, error) {
	jr, ok := e.r.(JournalReader)
	if !ok {
		return nil, ErrUnsupported
	}
	if e.quiet != nil {
		if err := e.quiet(ctx); err != nil {
			return nil, err
		}
	}
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	e.files++
	b, err := jr.Journal(ctx, q, MaxJournal)
	if err != nil {
		return nil, err
	}
	e.nbytes += int64(len(b))
	return b, e.th.WaitBytes(ctx, len(b))
}

// List renvoie les noms d'un dossier, au rythme du limiteur.
func (e *Env) List(ctx context.Context, dir string) ([]string, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	names, err := e.r.List(ctx, dir)
	if err == nil && len(names) > MaxEntries {
		return nil, fmt.Errorf("%s compte plus de %d entrées : %w", dir, MaxEntries, ErrTooLarge)
	}
	return names, err
}

// Fingerprint rend « sha256:<hex> » du contenu. Si le cache a la même taille et la même date
// (toutes deux connues), le fichier n'est pas relu.
func (e *Env) Fingerprint(ctx context.Context, path string) (string, FileInfo, error) {
	fp, info, _, err := e.fingerprint(ctx, path)
	return fp, info, err
}

// fingerprint rend aussi le contenu lu (nil si le cache a évité la lecture).
func (e *Env) fingerprint(ctx context.Context, path string) (string, FileInfo, []byte, error) {
	info, err := e.Stat(ctx, path)
	if err != nil {
		return "", FileInfo{}, nil, err
	}
	if info.IsDir {
		return "", info, nil, ErrIsDir
	}
	if c, ok := e.cache[path]; ok && info.Size >= 0 && !info.ModTime.IsZero() &&
		c.Size == info.Size && c.ModTime.Equal(info.ModTime) && c.Fingerprint != "" {
		return c.Fingerprint, info, nil, nil
	}
	b, err := e.Read(ctx, path)
	if err != nil {
		return "", info, nil, err
	}
	sum := sha256.Sum256(b)
	info.Size = int64(len(b))
	return "sha256:" + hex.EncodeToString(sum[:]), info, b, nil
}
