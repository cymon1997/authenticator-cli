//go:build unix

package clip

import "syscall"

// detached starts the clearer in a new session: no controlling terminal, so closing the
// terminal or Ctrl-C in it doesn't stop the clear.
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
