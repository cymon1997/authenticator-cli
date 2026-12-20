package cli

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

const doctorUsage = `Usage: authcli doctor

Checks the vault: which backend keeps its key and whether it unlocks, the data directory and file
modes, the number of accounts, when a backup was last exported, and whether the disk is encrypted.
Never prints a secret. Exits 0 when everything is fine, 1 when anything needs attention.
`

type doctorStatus int

const (
	statusOK doctorStatus = iota
	statusWarn
	statusFail
)

// doctorReport prints Doctor lines (DESIGN.md §5) to stdout and remembers the worst status.
type doctorReport struct {
	a     *app
	worst doctorStatus
}

func (r *doctorReport) line(s doctorStatus, format string, args ...any) {
	if s > r.worst {
		r.worst = s
	}
	word, sgr := "ok", sgrOK
	switch s {
	case statusWarn:
		word, sgr = "warn", sgrWarn
	case statusFail:
		word, sgr = "fail", sgrDanger
	}
	pad := fmt.Sprintf("%-6s", word)
	on := r.a.colourOn(r.a.d.stdoutTTY)
	fmt.Fprintf(r.a.stdout, "%s%s%s\n", paint(on, sgr, word), pad[len(word):], fmt.Sprintf(format, args...))
}

// cmdDoctor is `authcli doctor` (ENGINEERING.md §5.2; C14, C15).
func (a *app) cmdDoctor(ctx context.Context, args []string) int {
	fset := newFlagSet("doctor")
	if code, done := a.parseFlags(fset, args, doctorUsage); done {
		return code
	}
	if fset.NArg() > 0 {
		a.errorf("doctor takes no arguments.")
		return ExitError
	}
	dir, err := a.dataDir()
	if err != nil {
		return a.fail(err, "", "")
	}
	r := &doctorReport{a: a}

	cfg, err := vault.ReadConfig(dir)
	if err != nil {
		_, msg := describe(err, dir, "")
		r.line(statusFail, "%s", msg)
		return ExitError
	}

	// File modes first: opening the vault would tighten a file others can read.
	for _, s := range vault.Inspect(dir) {
		r.fileLine(s, cfg.Backend)
	}

	p, err := a.providerFor(cfg.Backend, dir)
	if err != nil {
		_, msg := describe(err, dir, cfg.Backend)
		r.line(statusFail, "backend: %s. %s", safeText(cfg.Backend), msg)
	} else if v, err := vault.Open(ctx, dir, p); err != nil {
		code, msg := describe(err, dir, cfg.Backend)
		if code == ExitInterrupted {
			return code
		}
		a.debugf("%v", err)
		r.line(statusFail, "backend: %s, doesn't unlock: %s", cfg.Backend, msg)
	} else {
		n := v.Count()
		v.Close()
		r.line(statusOK, "backend: %s, unlocks", cfg.Backend)
		r.line(statusOK, "vault: %d %s", n, plural(n, "account", "accounts"))
	}

	if cfg.LastExportAt == nil {
		r.line(statusWarn, "no backup recorded. Run \"authcli export -o FILE\".")
	} else {
		r.line(statusOK, "last backup: %s", showTime(*cfg.LastExportAt))
	}

	switch state, detail := a.d.diskEnc(dir); state {
	case keyprov.DiskEncrypted:
		r.line(statusOK, "disk encryption: on (%s)", detail)
	case keyprov.DiskPlain:
		r.line(statusWarn, "disk encryption: off (%s). Turn on full-disk encryption (LUKS or FileVault).", detail)
	default:
		r.line(statusWarn, "disk encryption: unknown (%s). Check that the disk is encrypted.", detail)
	}

	if tool, err := a.d.clip.Tool(); err == nil {
		r.line(statusOK, "clipboard: %s", tool)
	} else {
		// --copy is opt-in, so a machine without a clipboard (a headless box) isn't a problem.
		r.line(statusOK, "clipboard: none found. --copy needs %s.", clipHint(a.d.goos))
	}

	if r.worst != statusOK {
		return ExitError
	}
	return ExitOK
}

func (r *doctorReport) fileLine(s vault.FileStatus, backend string) {
	switch {
	case !s.Exists && s.Name == "lock":
		return // created on first use
	case !s.Exists && s.Name == "key file":
		if backend == keyprov.BackendPassphrase {
			r.line(statusFail, "key file: %s is missing", s.Path)
		}
		return
	case s.Exists && s.Name == "key file" && backend != keyprov.BackendPassphrase:
		r.line(statusWarn, "key file: %s is left over from a passphrase vault. The %s backend doesn't use it.", s.Path, backend)
		return
	case !s.Exists:
		r.line(statusFail, "%s: %s is missing", s.Name, s.Path)
	case s.OK():
		r.line(statusOK, "%s: %s (%s)", s.Name, s.Path, octal(s.Mode))
	case s.Symlink:
		r.line(statusFail, "%s: %s is a symlink", s.Name, s.Path)
	case !s.Owned:
		r.line(statusFail, "%s: %s isn't yours", s.Name, s.Path)
	case s.Mode&0o022 != 0:
		r.line(statusFail, "%s: %s is %s, others can write to it. Run \"chmod %s %s\".", s.Name, s.Path, octal(s.Mode), octal(s.Want), s.Path)
	default:
		r.line(statusWarn, "%s: %s is %s, want %s. Run \"chmod %s %s\".", s.Name, s.Path, octal(s.Mode), octal(s.Want), octal(s.Want), s.Path)
	}
}

func octal(m fs.FileMode) string { return fmt.Sprintf("%04o", uint32(m.Perm())) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
