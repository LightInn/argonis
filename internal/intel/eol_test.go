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
