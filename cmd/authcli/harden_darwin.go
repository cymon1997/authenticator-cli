package main

import "golang.org/x/sys/unix"

// harden is ADR 0001 D9 (C11): no core dumps. Best effort: a failure is ignored on purpose.
func harden() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}
