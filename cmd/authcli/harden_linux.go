package main

import "golang.org/x/sys/unix"

// harden is ADR 0001 D9 (C11): no core dumps, and on Linux no ptrace attach or /proc/<pid>/mem
// read by other processes of the user. Best effort: failures are ignored on purpose.
func harden() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
