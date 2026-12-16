package intrusion

import (
	"syscall"
	"testing"
	"time"
)

// Dans une goroutine dédiée : le fil verrouillé et abaissé disparaît avec elle.
func TestLowPriorityLowersThread(t *testing.T) {
	done := make(chan int, 1)
	go func() {
		release := LowPriority()
		defer release()
		p, _ := syscall.Getpriority(syscall.PRIO_PROCESS, 0)
		done <- p
	}()
	if p := <-done; p != 1 { // l'appel brut rend 20 - nice : nice 19 donne 1
		t.Fatalf("priorité brute = %d, attendu 1 (nice 19)", p)
	}
}

func TestThreadCPUGrows(t *testing.T) {
	done := make(chan time.Duration, 1)
	go func() {
		LowPriority()
		before := ThreadCPU()
		x := 0
		for end := time.Now().Add(30 * time.Millisecond); time.Now().Before(end); {
			x++
		}
		_ = x
		done <- ThreadCPU() - before
	}()
	if d := <-done; d <= 0 {
		t.Fatalf("temps CPU du fil = %v", d)
	}
}
