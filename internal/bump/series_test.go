package bump

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// La série d'une version : la majeure, et la mineure quand le tag en fixe une sous elle.
func TestSeries(t *testing.T) {
	for _, tc := range []struct{ v, series string }{
		{"7.17.27", "7.17"}, {"18.6-alpine", "18"}, {"11", "11"}, {"v0.167.28", "v0.167"}, {"2.45.2", "2.45"},
	} {
		if got := Series(mustParse(tc.v)); got != tc.series {
			t.Errorf("%s : série %q, attendu %q", tc.v, got, tc.series)
		}
	}
}

// Montée prudente : la dernière version de la même série, variante comprise ; jamais une autre majeure.
func TestNewestInSeries(t *testing.T) {
	for _, tc := range []struct {
		cur  string
		tags []string
		want string
	}{
		{"7.17.27", []string{"7.17.26", "7.17.27", "7.17.29", "8.19.3", "9.6.0", "latest"}, "7.17.29"},
		{"7.17.29", []string{"7.17.29", "8.19.3", "9.6.0"}, ""},
		{"18.6-alpine", []string{"18.6", "18.7", "18.7-alpine", "18.8-bookworm", "19.0-alpine", "18-alpine"}, "18.7-alpine"},
		{"2.45.2", []string{"2.45.3", "2.46.0", "3.7.4"}, "2.45.3"},
		{"11", []string{"11", "11.8.2", "12", "13"}, ""},
	} {
		got, _ := NewestInSeries(mustParse(tc.cur), tc.tags)
		if got != tc.want {
			t.Errorf("%s : %q, attendu %q", tc.cur, got, tc.want)
		}
	}
}

// Un tag qui ne fixe que le début d'une version suit sa série quand le registre publie des tags
// plus précis qui le prolongent.
func TestFloatsInSeries(t *testing.T) {
	for _, tc := range []struct {
		cur   string
		tags  []string
		float bool
	}{
		{"11", []string{"11", "11.8", "11.8.2", "12"}, true},
		{"7.2", []string{"7.2", "7.2.5", "7.4.1"}, true},
		{"17-alpine", []string{"17-alpine", "17.6-alpine"}, true},
		{"17-alpine", []string{"17-alpine", "17.6"}, false}, // une autre variante ne compte pas
		{"18.6-alpine", []string{"18.6-alpine", "18.7-alpine"}, false},
		{"7.17.27", []string{"7.17.27", "7.17.27.1"}, false},
		{"42", []string{"41", "42", "43"}, false}, // versions entières : rien ne prolonge 42
	} {
		if got := FloatsInSeries(mustParse(tc.cur), tc.tags); got != tc.float {
			t.Errorf("%s : %v, attendu %v", tc.cur, got, tc.float)
		}
	}
}

// Inspect tire de la même liste de tags la dernière version toutes séries confondues, celle de la
// série, et si la série est à jour.
func TestInspectSeries(t *testing.T) {
	ctx := context.Background()
	tags := []string{"7.17.27", "7.17.29", "8.19.3", "9.6.0"}
	c := &Checker{
		HTTP:     http.DefaultClient,
		ListTags: func(context.Context, string) ([]string, error) { return tags, nil },
		Labels:   func(context.Context, string) map[string]string { return nil },
	}
	v, err := c.Inspect(ctx, Dep{Kind: KindImage, Name: "elasticsearch", Current: "7.17.27"})
	if err != nil || v.Update == nil || v.Update.Latest != "9.6.0" || v.InSeries != "7.17.29" || v.SeriesUpToDate || v.SeriesFloating {
		t.Errorf("7.17.27 : %+v %v", v, err)
	}
	v, err = c.Inspect(ctx, Dep{Kind: KindImage, Name: "elasticsearch", Current: "7.17.29"})
	if err != nil || v.Update == nil || v.InSeries != "" || !v.SeriesUpToDate {
		t.Errorf("7.17.29 : %+v %v", v, err)
	}
	tags = []string{"11", "11.8.2", "13"}
	v, err = c.Inspect(ctx, Dep{Kind: KindImage, Name: "mariadb", Current: "11"})
	if err != nil || !v.SeriesFloating {
		t.Errorf("mariadb:11 : %+v %v", v, err)
	}
}

// Une image que le registre ne connaît pas (Docker Hub répond 401 pour un dépôt inexistant) est
// dite « non publiée », pas « en panne ».
func TestInspectNotPublished(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusNotFound} {
		c := &Checker{
			HTTP:     http.DefaultClient,
			ListTags: func(context.Context, string) ([]string, error) { return nil, &transport.Error{StatusCode: code} },
			Labels:   func(context.Context, string) map[string]string { return nil },
		}
		if _, err := c.Inspect(context.Background(), Dep{Kind: KindImage, Name: "postiz-custom", Current: "local"}); !errors.Is(err, ErrNotPublished) {
			t.Errorf("%d : %v", code, err)
		}
	}
	// Un registre nommé qui refuse est un registre privé sans identifiants : à signaler.
	private := &Checker{
		HTTP: http.DefaultClient,
		ListTags: func(context.Context, string) ([]string, error) {
			return nil, &transport.Error{StatusCode: http.StatusUnauthorized}
		},
	}
	if _, err := private.Inspect(context.Background(), Dep{Kind: KindImage, Name: "ghcr.io/me/app", Current: "1.0.0"}); err == nil || errors.Is(err, ErrNotPublished) {
		t.Errorf("registre privé : %v", err)
	}
	c := &Checker{
		HTTP: http.DefaultClient,
		ListTags: func(context.Context, string) ([]string, error) {
			return nil, &transport.Error{StatusCode: http.StatusBadGateway}
		},
	}
	if _, err := c.Inspect(context.Background(), Dep{Kind: KindImage, Name: "nginx", Current: "1.27"}); err == nil || errors.Is(err, ErrNotPublished) {
		t.Errorf("une panne n'est pas une image absente : %v", err)
	}
}
