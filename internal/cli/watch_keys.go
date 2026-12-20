//go:build linux || darwin

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// watchKeys puts the terminal in cbreak mode (no line buffering, no echo, signals still on, so
// Ctrl-C still interrupts) and returns a channel closed when q is pressed, plus the function that
// puts the terminal back. Without a terminal, the channel never closes and only Ctrl-C quits.
func watchKeys() (<-chan struct{}, func()) {
	quit := make(chan struct{})
	tty, err := os.OpenFile("/dev/tty", os.O_RDONLY, 0)
	if err != nil {
		return quit, func() {}
	}
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		tty.Close()
		return quit, func() {}
	}
	raw := *old
	raw.Lflag &^= unix.ICANON | unix.ECHO
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &raw); err != nil {
		tty.Close()
		return quit, func() {}
	}
	go func() {
		b := make([]byte, 1)
		for {
			n, err := tty.Read(b)
			if err != nil {
				return
			}
			if n == 1 && (b[0] == 'q' || b[0] == 'Q') {
				close(quit)
				return
			}
		}
	}()
	// tty stays open for the reader; the process exits right after watch returns.
	return quit, func() { _ = unix.IoctlSetTermios(fd, ioctlSetTermios, old) }
}
