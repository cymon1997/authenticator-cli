package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

const initUsage = `Usage: authcli init [--backend auto|keychain|passphrase]

Creates the vault and its data key. The key is kept in the OS keychain (macOS Keychain, or the
Secret Service on Linux) or, where there is none, in a key file sealed with a passphrase of at
least 12 characters, asked twice. auto (the default) uses the keychain when it can be reached.

Set AUTHCLI_PASSPHRASE_FILE to a 0600 file holding the passphrase to run it from a script.
`

// newFlagSet returns a flag set that reports errors to the caller instead of printing them.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseFlags parses a command's flags. done is set when the caller should return code: help was
// asked for (printed to stdout, exit 0) or the flags were wrong (exit 1).
func (a *app) parseFlags(fs *flag.FlagSet, args []string, help string) (code int, done bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(a.stdout, help)
			return ExitOK, true
		}
		a.errorf("%s. Run \"authcli %s --help\".", flagErrorText(err), fs.Name())
		return ExitError, true
	}
	return 0, false
}

// flagErrorText rewrites a flag package error so it never echoes what was typed, which could be
// a secret pasted in the wrong place (C3, C5). An unknown flag is named only when it can't be a
// secret: at most 15 characters (a secret is at least 16 base32 characters) of a-z and "-".
func flagErrorText(err error) string {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
		name = strings.TrimLeft(name, "-")
		if len(name) > 0 && len(name) <= 15 && strings.Trim(name, "abcdefghijklmnopqrstuvwxyz-") == "" {
			return "unknown flag --" + name
		}
		return "unknown flag"
	}
	if _, rest, ok := strings.Cut(msg, " for flag -"); ok && strings.HasPrefix(msg, "invalid value ") {
		name, _, _ := strings.Cut(rest, ":")
		return "invalid value for --" + name
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return "--" + strings.TrimLeft(name, "-") + " needs a value"
	}
	return "invalid flags"
}

// providerFor returns the key provider a vault's config.json names.
func (a *app) providerFor(backend, dir string) (keyprov.Provider, error) {
	switch backend {
	case keyprov.BackendKeychain:
		return a.d.keychain(), nil
	case keyprov.BackendPassphrase:
		return keyprov.NewPassphrase(a.d.keyFile(dir), a.askPassphrase), nil
	default:
		return nil, errUnknownBackend
	}
}

// cmdInit is `authcli init` (ENGINEERING.md §5.2, ADR 0001 D7).
func (a *app) cmdInit(ctx context.Context, args []string) int {
	fs := newFlagSet("init")
	backend := fs.String("backend", "auto", "")
	if code, done := a.parseFlags(fs, args, initUsage); done {
		return code
	}
	if fs.NArg() > 0 {
		a.errorf("init takes no arguments. Run \"authcli init --help\".")
		return ExitError
	}
	dir, err := a.dataDir()
	if err != nil {
		return a.fail(err, "", "")
	}

	keychain := a.d.keychain()
	passphrase, _ := a.providerFor(keyprov.BackendPassphrase, dir)
	var p keyprov.Provider
	switch *backend {
	case keyprov.BackendKeychain:
		p = keychain
	case keyprov.BackendPassphrase:
		p = passphrase
	case "auto":
		choice, reason := keyprov.AutoBackend(a.d.goos, a.d.getenv)
		switch {
		case choice == keyprov.BackendPassphrase:
			a.warnf("%s. Using a passphrase instead.", noKeychainReason(reason))
			p = passphrase
		case a.d.goos == "linux":
			// The bus is there, but only a write shows whether a Secret Service answers on it.
			p = keyprov.WithFallback(keychain, passphrase, func(err error) {
				if errors.Is(err, keyprov.ErrKeyExists) {
					a.warnf("a keychain vault already exists. Using a passphrase for this one instead.")
					a.debugf("%v", err)
					return
				}
				a.warnf("the keychain (Secret Service) didn't accept the key. Using a passphrase instead.")
				a.debugf("%v", err)
			})
		default:
			p = keychain
		}
	default:
		a.errorf("--backend must be auto, keychain or passphrase.")
		return ExitError
	}

	v, err := vault.Init(ctx, dir, p)
	if err != nil {
		return a.fail(err, dir, p.Name())
	}
	v.Close()

	where := "the keychain"
	if p.Name() == keyprov.BackendPassphrase {
		where = "a key file sealed with the passphrase"
	}
	a.infof("vault created in %s. Its key is in %s.", dir, where)
	a.infof("next: back it up with \"authcli export -o FILE\", and keep the phone authenticator as well.")
	return ExitOK
}

func noKeychainReason(reason error) string {
	switch {
	case errors.Is(reason, keyprov.ErrNoSessionBus):
		return "no keychain: there is no D-Bus session (DBUS_SESSION_BUS_ADDRESS is empty), as over SSH"
	default:
		return "no keychain is supported on this OS"
	}
}

// parseArgs is parseFlags for commands that take positional arguments: flags may come before or
// after them (`authcli rm github --yes`). After "--" everything is positional.
func (a *app) parseArgs(fs *flag.FlagSet, args []string, help string) (pos []string, code int, done bool) {
	for {
		if code, done := a.parseFlags(fs, args, help); done {
			return nil, code, true
		}
		rest := fs.Args()
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(pos, rest...), 0, false
		}
		if len(rest) == 0 {
			return pos, 0, false
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// openVault opens the vault in the data directory with the key provider its config.json names.
// On error it has already printed the message; code is the exit code to return.
func (a *app) openVault(ctx context.Context) (v *vault.Vault, code int, err error) {
	dir, err := a.dataDir()
	if err != nil {
		return nil, a.fail(err, "", ""), err
	}
	cfg, err := vault.ReadConfig(dir)
	if err != nil {
		return nil, a.fail(err, dir, ""), err
	}
	p, err := a.providerFor(cfg.Backend, dir)
	if err != nil {
		return nil, a.fail(err, dir, cfg.Backend), err
	}
	v, err = vault.Open(ctx, dir, p)
	if err != nil {
		return nil, a.fail(err, dir, cfg.Backend), err
	}
	if v.Tightened() {
		a.warnf("the vault was readable by others. It is now 0600.")
	}
	return v, ExitOK, nil
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
