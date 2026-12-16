package intrusion

import (
	"runtime"
	"syscall"
	"time"
)

// LowPriority abaisse la priorité CPU du fil courant au plus bas (nice 19). À appeler au début
// d'une goroutine dédiée : le fil est verrouillé sur elle et disparaît avec elle, donc aucun fil
// à basse priorité ne retourne dans le pool du reste du collecteur. release ne fait donc rien de
// plus ; il existe pour que l'appelant l'écrive dans un defer sans se poser la question.
// Un échec de setpriority est ignoré : le limiteur de débit reste la protection principale.
func LowPriority() (release func()) {
	runtime.LockOSThread()
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 19)
	return func() {}
}

// ThreadCPU est le temps CPU consommé par le fil courant (RUSAGE_THREAD = 1 sous Linux).
func ThreadCPU() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(1, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
