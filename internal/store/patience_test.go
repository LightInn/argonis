package store

import (
	"context"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Toute écriture du Store attend le verrou par retryBusy : en silence pour un service, en le
// disant et avec une borne pour une commande (OpenPatient). Une écriture directe sur s.db
// n'attendait que busy_timeout : une seconde pour une commande, puis « database is locked »
// (ReplaceKubeCoverage, ForgetGestures, les transactions d'intrusion avant ce test). Seules
// exec et begin parlent à s.db pour écrire.
func TestWritesGoThroughRetry(t *testing.T) {
	allowed := map[string]bool{"exec": true, "begin": true}
	writes := map[string]bool{"Exec": true, "ExecContext": true, "Begin": true, "BeginTx": true, "Prepare": true, "PrepareContext": true, "Conn": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || allowed[fn.Name.Name] {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.SelectorExpr)
				if !ok || !writes[call.Sel.Name] {
					return true
				}
				if inner, ok := call.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "db" {
					if id, ok := inner.X.(*ast.Ident); ok && id.Name == "s" {
						t.Errorf("%s : %s écrit par s.db.%s, sans retryBusy (passer par s.exec ou s.begin)", fset.Position(call.Pos()), fn.Name.Name, call.Sel.Name)
					}
				}
				return true
			})
		}
	}
}

// Sonde de la relecture : une commande (OpenPatient) dont une écriture tombe pendant qu'un
// service tient le verrou 2 s. Elle dit qu'elle attend, puis réussit ; avant, l'écriture
// directe de ReplaceKubeCoverage échouait au bout d'une seconde en « database is locked ».
func TestPatientDirectWritesWait(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "argonis.db")
	svc, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	if err := svc.MarkGestures(ctx, "hook", map[string]int{"geste": 1}); err != nil {
		t.Fatal(err)
	}
	var said atomic.Int32
	cmd, err := OpenPatient(ctx, path, Patience{Max: 30 * time.Second, Waiting: func() { said.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Close() }()

	for _, w := range []struct {
		name  string
		write func() error
	}{
		{"ReplaceKubeCoverage", func() error {
			return cmd.ReplaceKubeCoverage(ctx, "srv-a", &report.KubeCluster{Cluster: "prod", Node: "srv-a"})
		}},
		{"ForgetGestures", func() error {
			if err := cmd.ForgetGestures(ctx, "hook", func(string, time.Time) bool { return false }); err != nil {
				return err
			}
			var n int
			if err := cmd.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notified_gestures`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("geste non oublié : %d %v", n, err)
			}
			return nil
		}},
	} {
		held := make(chan struct{})
		go func() {
			_ = svc.tx(ctx, func(*sql.Tx) error {
				close(held)
				time.Sleep(2 * time.Second)
				return nil
			})
		}()
		<-held
		if err := w.write(); err != nil {
			t.Fatalf("%s, verrou tenu 2 s : %v", w.name, err)
		}
	}
	if said.Load() != 1 {
		t.Fatalf("l'attente doit être dite une fois : %d", said.Load())
	}
}
