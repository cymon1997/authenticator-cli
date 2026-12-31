// Package cli holds authcli's commands, flags, output and exit-code mapping. It is the only
// package that writes to stdout and stderr and reads the terminal (ENGINEERING.md §1).
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/clip"
	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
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
  init      Create the vault and choose where its key is kept
  add       Add an account: asks for the secret, or reads an otpauth:// URI
  ls        List accounts: issuer, account, type and tags (never a secret)
  code      Print an account's current code; --copy also copies it for 20 seconds
  watch     Show matching codes live, with a countdown
  rename    Change an account's issuer or account name
  tag       Add or remove an account's tags
  rm        Remove an account
  import    Add accounts from QR images, otpauth:// files or a Google Authenticator export
  export    Write an encrypted backup of every account
  import-backup
            Restore or merge accounts from an encrypted backup
  doctor    Check the vault, its key, file modes, backups and disk encryption
  completion
            Print the completion script for bash, zsh or fish
  version   Print the version
  help      Show this help

Global flags:
  --dir PATH    Data directory (default: $AUTHCLI_DIR, $XDG_DATA_HOME/authcli or ~/.local/share/authcli)
  --no-color    No colour in the output
`

// deps are the outside world a command touches. Run uses the real one; tests swap parts.
type deps struct {
	goos       string
	getenv     func(string) string
	keychain   func() keyprov.Provider
	keyFile    func(dir string) keyprov.KeyFile
	prompt     func(ctx context.Context, label string) ([]byte, error) // hidden
	promptLine func(ctx context.Context, label string) (string, error) // visible
	width      func() int
	stdin      io.Reader
	now        func() time.Time
	diskEnc    func(dir string) (keyprov.DiskState, string)
	clip       clipboard
	sleep      func(ctx context.Context, d time.Duration) error
	after      func(d time.Duration) <-chan time.Time
	keys       func() (quit <-chan struct{}, restore func())
	stdoutTTY  bool
	stderrTTY  bool
}

func realDeps(stdout, stderr io.Writer) deps {
	return deps{
		goos:       runtime.GOOS,
		getenv:     os.Getenv,
		keychain:   func() keyprov.Provider { return keyprov.NewKeychain() },
		keyFile:    func(dir string) keyprov.KeyFile { return vault.NewKeyFileStore(dir) },
		prompt:     promptHidden,
		promptLine: promptLine,
		width:      func() int { return termWidth(stdout) },
		stdin:      os.Stdin,
		now:        time.Now,
		diskEnc:    keyprov.DiskEncryption,
		clip:       sysClipboard{},
		sleep:      sleepCtx,
		after:      time.After,
		keys:       watchKeys,
		stdoutTTY:  isTerminal(stdout),
		stderrTTY:  isTerminal(stderr),
	}
}

// app is one invocation: its streams, global flags and deps.
type app struct {
	info    BuildInfo
	stdout  io.Writer
	stderr  io.Writer
	dirFlag string
	noColor bool
	d       deps
}

// Run executes one authcli invocation and returns its exit code.
func Run(info BuildInfo, args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return run(ctx, info, args, stdout, stderr, realDeps(stdout, stderr))
}

func run(ctx context.Context, info BuildInfo, args []string, stdout, stderr io.Writer, d deps) int {
	a := &app{info: info, stdout: stdout, stderr: stderr, d: d}
	rest, err := a.parseGlobal(args)
	if err != nil {
		a.errorf("%s.", err)
		return ExitError
	}
	if len(rest) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitError
	}
	cmd, cargs := rest[0], rest[1:]
	switch cmd {
	case "init":
		return a.cmdInit(ctx, cargs)
	case "add":
		return a.cmdAdd(ctx, cargs)
	case "doctor":
		return a.cmdDoctor(ctx, cargs)
	case "ls":
		return a.cmdLS(ctx, cargs)
	case "rename":
		return a.cmdRename(ctx, cargs)
	case "tag":
		return a.cmdTag(ctx, cargs)
	case "rm":
		return a.cmdRm(ctx, cargs)
	case "code":
		return a.cmdCode(ctx, cargs)
	case "watch":
		return a.cmdWatch(ctx, cargs)
	case clip.ClearCommand:
		return a.cmdClipClear(ctx, cargs)
	case completeCommand:
		return a.cmdComplete(ctx, cargs)
	case "import":
		return a.cmdImport(ctx, cargs)
	case "export":
		return a.cmdExport(ctx, cargs)
	case "import-backup":
		return a.cmdImportBackup(ctx, cargs)
	case "completion":
		return a.cmdCompletion(cargs)
	case "version":
		if len(cargs) > 0 {
			a.errorf("version takes no arguments.")
			return ExitError
		}
		fmt.Fprintln(stdout, info.String())
		return ExitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	default:
		a.errorf("unknown command %q. Run \"authcli help\".", cmd)
		return ExitError
	}
}

// parseGlobal takes --dir and --no-color out of args, wherever they are (ENGINEERING.md §5.1).
func (a *app) parseGlobal(args []string) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return append(rest, args[i:]...), nil
		case arg == "--no-color":
			a.noColor = true
		case arg == "--dir":
			if i+1 >= len(args) || args[i+1] == "" {
				return nil, fmt.Errorf("--dir needs a path")
			}
			i++
			a.dirFlag = args[i]
		case strings.HasPrefix(arg, "--dir="):
			a.dirFlag = strings.TrimPrefix(arg, "--dir=")
			if a.dirFlag == "" {
				return nil, fmt.Errorf("--dir needs a path")
			}
		default:
			rest = append(rest, arg)
		}
	}
	return rest, nil
}

// dataDir resolves the data directory (ADR 0001 D2).
func (a *app) dataDir() (string, error) { return vault.Dir(a.dirFlag) }

// Panicked reports a recovered panic on stderr and returns the exit code. The stack is printed
// only with AUTHCLI_DEBUG=1 (ENGINEERING.md §6).
func Panicked(stderr io.Writer, r any) int {
	fmt.Fprintln(stderr, "authcli: internal error. Run with AUTHCLI_DEBUG=1 and report it.")
	if os.Getenv("AUTHCLI_DEBUG") == "1" {
		fmt.Fprintf(stderr, "panic: %v\n%s", r, debug.Stack())
	}
	return ExitError
}
