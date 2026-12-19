package inventory

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// BenchmarkScanImage : l'analyse d'une image dont la taille varie (fichiers sans intérêt pour
// l'inventaire, comme les ressources d'une application). La mémoire ne doit pas suivre la taille.
func BenchmarkScanImage(b *testing.B) {
	for _, mb := range []int{1, 50, 200} {
		b.Run(fmt.Sprintf("%dMo", mb), func(b *testing.B) {
			r := rand.New(rand.NewPCG(1, 2))
			files := map[string]string{
				"etc/os-release":        osRelease,
				"var/lib/dpkg/status":   dpkgStatus,
				"app/package-lock.json": packageLock,
			}
			per := 64 << 10
			for i := 0; i < mb*(1<<20)/per; i++ {
				buf := make([]byte, per)
				for j := range buf {
					buf[j] = byte(r.Uint32())
				}
				files[fmt.Sprintf("app/assets/f%05d.bin", i)] = string(buf)
			}
			data := layer(b, files)
			l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
			if err != nil {
				b.Fatal(err)
			}
			img, err := mutate.AppendLayers(empty.Image, l)
			if err != nil {
				b.Fatal(err)
			}
			tag, _ := name.NewTag("argonis/bench:1")
			path := filepath.Join(b.TempDir(), "img.tar")
			if err := tarball.WriteToFile(path, tag, img); err != nil {
				b.Fatal(err)
			}
			data = nil // l'ouvreur de couche la capture : on la relâche avant de mesurer
			runtime.GC()
			var base runtime.MemStats
			runtime.ReadMemStats(&base)
			var peak uint64
			for b.Loop() {
				stop, done := make(chan struct{}), make(chan struct{})
				go func() { // échantillonne le tas pendant l'analyse
					defer close(done)
					var m runtime.MemStats
					for {
						runtime.ReadMemStats(&m)
						peak = max(peak, m.HeapAlloc)
						select {
						case <-stop:
							return
						case <-time.After(3 * time.Millisecond):
						}
					}
				}()
				_, err := ScanImageTarball(context.Background(), path)
				close(stop)
				<-done
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(peak-min(peak, base.HeapAlloc))/(1<<20), "Mo-pic-au-dessus-de-la-base")
		})
	}
}
