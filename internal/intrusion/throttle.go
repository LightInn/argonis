package intrusion

import (
	"context"
	"time"
)

// Clock permet de tester sans attendre pour de vrai.
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RealClock est l'horloge du système.
func RealClock() Clock { return realClock{} }

// Throttle borne le nombre de fichiers et d'octets lus par seconde. Chaque ressource garde
// l'instant avant lequel elle ne doit pas être reprise ; la première demande passe tout de suite.
// Un *Throttle nil ne limite rien.
type Throttle struct {
	clock           Clock
	fileGap         time.Duration // durée d'un fichier (0 : pas de limite)
	bytesPerSec     int64
	nextFile, nextB time.Time
}

// NewThrottle : 0 pour ne pas limiter la ressource correspondante.
func NewThrottle(filesPerSec, bytesPerSec int, c Clock) *Throttle {
	if c == nil {
		c = RealClock()
	}
	t := &Throttle{clock: c, bytesPerSec: int64(bytesPerSec)}
	if filesPerSec > 0 {
		t.fileGap = time.Second / time.Duration(filesPerSec)
	}
	return t
}

// Clock rend l'horloge du limiteur, l'horloge réelle s'il est nil.
func (t *Throttle) Clock() Clock {
	if t == nil {
		return RealClock()
	}
	return t.clock
}

func (t *Throttle) wait(ctx context.Context, next *time.Time, cost time.Duration) error {
	now := t.clock.Now()
	if next.After(now) {
		if err := t.clock.Sleep(ctx, next.Sub(now)); err != nil {
			return err
		}
		now = *next
	}
	*next = now.Add(cost)
	return ctx.Err()
}

// WaitFile attend son tour pour ouvrir un fichier.
func (t *Throttle) WaitFile(ctx context.Context) error {
	if t == nil || t.fileGap == 0 {
		return ctx.Err()
	}
	return t.wait(ctx, &t.nextFile, t.fileGap)
}

// WaitBytes attend son tour pour lire n octets.
func (t *Throttle) WaitBytes(ctx context.Context, n int) error {
	if t == nil || t.bytesPerSec <= 0 || n <= 0 {
		return ctx.Err()
	}
	return t.wait(ctx, &t.nextB, time.Duration(int64(n))*time.Second/time.Duration(t.bytesPerSec))
}
