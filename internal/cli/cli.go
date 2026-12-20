// Package cli holds authcli's commands, flags, output and exit-code mapping. It is the only
// package that writes to stdout and stderr (ENGINEERING.md §1).
package cli

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

// Exit codes (ENGINEERING.md §5.3).
const (
	ExitOK          = 0
	ExitError       = 1
	ExitAmbiguous   = 2
	ExitLocked      = 3
	ExitInterrupted = 130
)

// BuildInfo describes the running binary. Version and Commit come from -ldflags.
type BuildInfo struct {
	Version   string
	Commit    string
	GoVersion string
	OS        string
	Arch      string
}

// String formats the version line: authcli <version> (<commit>, <go version>, <os>/<arch>).
func (b BuildInfo) String() string {
	return fmt.Sprintf("authcli %s (%s, %s, %s/%s)", b.Version, b.Commit, b.GoVersion, b.OS, b.Arch)
}

const usage = `authcli: a command-line authenticator for Linux and macOS.

Usage:
  authcli <command> [flags] [args]

Commands:
  version   Print the version
  help      Show this help
`

// Run executes one authcli invocation and returns its exit code.
func Run(info BuildInfo, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitError
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			fmt.Fprintln(stderr, "authcli: version takes no arguments.")
			return ExitError
		}
		fmt.Fprintln(stdout, info.String())
		return ExitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "authcli: unknown command %q. Run \"authcli help\".\n", args[0])
		return ExitError
	}
}

// Panicked reports a recovered panic on stderr and returns the exit code. The stack is printed
// only with AUTHCLI_DEBUG=1 (ENGINEERING.md §6).
func Panicked(stderr io.Writer, r any) int {
	fmt.Fprintln(stderr, "authcli: internal error. Run with AUTHCLI_DEBUG=1 and report it.")
	if os.Getenv("AUTHCLI_DEBUG") == "1" {
		fmt.Fprintf(stderr, "panic: %v\n%s", r, debug.Stack())
	}
	return ExitError
}
