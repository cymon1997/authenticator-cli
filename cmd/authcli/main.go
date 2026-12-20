// Command authcli is a command-line TOTP/HOTP authenticator for Linux and macOS.
//
// main only hardens the process (ADR 0001 D9), wires the build information, recovers panics and
// sets the exit code. Everything else, including all output, lives in internal/cli
// (ENGINEERING.md §1).
package main

import (
	"os"
	"runtime"

	"github.com/cymon1997/authenticator-cli/internal/cli"
)

// Set at build time with -ldflags "-X main.version=… -X main.commit=…" (see the Makefile).
var (
	version = "dev"
	commit  = "none"
)

func main() {
	harden()
	os.Exit(run())
}

func run() (code int) {
	defer func() {
		if r := recover(); r != nil {
			code = cli.Panicked(os.Stderr, r)
		}
	}()
	info := cli.BuildInfo{
		Version:   version,
		Commit:    commit,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
	return cli.Run(info, os.Args[1:], os.Stdout, os.Stderr)
}
