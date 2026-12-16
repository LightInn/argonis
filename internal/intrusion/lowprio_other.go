//go:build !linux

package intrusion

import "time"

// LowPriority ne fait rien hors Linux : le limiteur de débit reste la protection.
func LowPriority() (release func()) { return func() {} }

// ThreadCPU n'est pas mesuré hors Linux.
func ThreadCPU() time.Duration { return 0 }
