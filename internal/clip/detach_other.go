//go:build !unix

package clip

import "syscall"

// detached: Windows isn't a target (ENGINEERING.md §2); the clearer just starts normally.
func detached() *syscall.SysProcAttr { return nil }
