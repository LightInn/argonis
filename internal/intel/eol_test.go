package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEOLCycles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/postgresql.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, `[
			{"cycle":"17","releaseDate":"2024-09-26","eol":"2029-11-08","latest":"17.2","lts":false},
			{"cycle":"12","eol":"2024-11-21","latest":"12.22"},
			{"cycle":9.6,"eol":true,"latest":"9.6.24"},
			{"cycle":"devel","eol":false,"latest":"18beta1"},
			{"eol":"2000-01-01"}]`)
	}))
	defer srv.Close()
	e := NewEOL(srv.URL+"/api/", "test")
	cs, err := e.Cycles(context.Background(), "postgresql")
	if err != nil || len(cs) != 4 {
		t.Fatalf("branches : %+v, %v", cs, err)
	}
	if cs[0].Cycle != "17" || cs[0].Latest != "17.2" || cs[0].EOL.Format("2006-01-02") != "2029-11-08" || cs[0].Ended {
		t.Errorf("branche 17 : %+v", cs[0])
	}
	if cs[2].Cycle != "9.6" || !cs[2].Ended || !cs[2].EOL.IsZero() {
		t.Errorf("branche 9.6 : %+v", cs[2])
	}
	if cs[3].Ended || !cs[3].EOL.IsZero() {
		t.Errorf("branche maintenue : %+v", cs[3])
	}
	if _, err := e.Cycles(context.Background(), "absent"); err == nil {
		t.Error("404 accepté")
	}
}

// Les systèmes : « eol » (Debian : fin de la LTS) et « extendedSupport » (ELTS, ESM), une date
// ou false.
func TestEOLCyclesExtended(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `[
			{"cycle":"11","codename":"Bullseye","eol":"2026-08-31","support":"2024-08-14","extendedSupport":"2031-06-30","latest":"11.11"},
			{"cycle":"6","eol":"2016-02-29","extendedSupport":false}]`)
	}))
	defer srv.Close()
	cs, err := NewEOL(srv.URL, "test").Cycles(context.Background(), "debian")
	if err != nil || len(cs) != 2 {
		t.Fatalf("branches : %+v, %v", cs, err)
	}
	if cs[0].EOL.Format("2006-01-02") != "2026-08-31" || cs[0].Extended.Format("2006-01-02") != "2031-06-30" {
		t.Errorf("Debian 11 : %+v", cs[0])
	}
	if !cs[1].Extended.IsZero() {
		t.Errorf("sans support étendu : %+v", cs[1])
	}
}
