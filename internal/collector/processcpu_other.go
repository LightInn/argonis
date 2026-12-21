//go:build !linux

package collector

import "time"

// processCPU : inconnu hors de Linux.
func processCPU() time.Duration { return 0 }
