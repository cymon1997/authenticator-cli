package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

const addUsage = `Usage: authcli add [flags]
       authcli add --uri-file FILE|- [--tag T] [--force]

Adds one account. Without --uri-file it asks for the issuer and account (unless given as flags),
then the secret with hidden input. The secret is never a flag or an argument, so it stays out of
your shell history and the process list.

With --uri-file it reads one otpauth:// URI from FILE, or from stdin with "-". The URI sets the
issuer, account and code settings; only --tag and --force may be added.

The first code is printed so you can check the secret was typed correctly.

Flags:
  --issuer S       Website or service, e.g. GitHub
  --account S      Account name, e.g. an email address
  --type T         totp (default) or hotp
  --algorithm A    SHA1 (default), SHA256 or SHA512
  --digits N       6 (default) to 8
  --period N       Seconds per code, 15 to 120 (default 30; totp only)
  --counter N      Starting counter (default 0; hotp only)
  --tag T          Tag the account (repeatable): a-z, 0-9, _ and -
  --uri-file PATH  Read one otpauth:// URI from PATH, or stdin with -
  --force          Replace an existing account with the same issuer and account
`

// Prompt labels for add (DESIGN.md §5).
const (
	labelIssuer  = "Issuer: "
	labelAccount = "Account: "
	labelSecret  = "Secret (hidden): "
)

// maxURIFile caps --uri-file input (C12: URI files ≤ 1 MB).
const maxURIFile = 1 << 20

// errNoSecretTerminal: add needs the secret and there is no terminal to ask on (exit 1).
var errNoSecretTerminal = errors.New("no terminal for the secret")

// usageError is a message about the command line or its input, printed as is (exit 1). It never
// quotes input that could hold a secret.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usageErrorf(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

// duplicateError carries the pair that already exists, for ENGINEERING.md §6's message.
type duplicateError struct{ id string }

func (e *duplicateError) Error() string { return e.id + ": " + otp.ErrDuplicate.Error() }
func (e *duplicateError) Unwrap() error { return otp.ErrDuplicate }

// tagList is the repeatable --tag flag.
type tagList []string

func (t *tagList) String() string { return strings.Join(*t, ",") }
func (t *tagList) Set(v string) error {
	if !slices.Contains(*t, v) {
		*t = append(*t, v)
	}
	return nil
}

// cmdAdd is `authcli add` (F1; ENGINEERING.md §5.2, §5.4).
func (a *app) cmdAdd(ctx context.Context, args []string) int {
	fs := newFlagSet("add")
	issuer := fs.String("issuer", "", "")
	account := fs.String("account", "", "")
	typ := fs.String("type", string(otp.TypeTOTP), "")
	alg := fs.String("algorithm", string(otp.SHA1), "")
	digits := fs.Int("digits", otp.DefaultDigits, "")
	period := fs.Int("period", otp.DefaultPeriod, "")
	counter := fs.Uint64("counter", 0, "")
	uriFile := fs.String("uri-file", "", "")
	force := fs.Bool("force", false, "")
	var tags tagList
	fs.Var(&tags, "tag", "")
	if code, done := a.parseFlags(fs, args, addUsage); done {
		return code
	}
	if fs.NArg() > 0 {
		// The argument may be a secret someone tried to pass: never echo it.
		a.errorf("add takes no arguments. The secret is asked for, or read with --uri-file. Run \"authcli add --help\".")
		return ExitError
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	dir, err := a.dataDir()
	if err != nil {
		return a.fail(err, "", "")
	}
	// Check for a vault before asking for a secret, so nobody types one for nothing.
	cfg, err := vault.ReadConfig(dir)
	if err != nil {
		return a.fail(err, dir, "")
	}

	var acct otp.Account
	if set["uri-file"] {
		for _, name := range []string{"issuer", "account", "type", "algorithm", "digits", "period", "counter"} {
			if set[name] {
				a.errorf("--%s can't be used with --uri-file: the URI sets it.", name)
				return ExitError
			}
		}
		acct, err = a.readURIAccount(*uriFile)
	} else {
		acct, err = a.promptAccount(ctx, set, *issuer, *account, *typ, *alg, *digits, *period, *counter)
	}
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	defer acct.Secret.Wipe()
	for _, t := range tags {
		if !slices.Contains(acct.Tags, t) {
			acct.Tags = append(acct.Tags, t)
		}
	}
	if err := acct.Validate(); err != nil {
		return a.fail(err, dir, cfg.Backend)
	}

	p, err := a.providerFor(cfg.Backend, dir)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	v, err := vault.Open(ctx, dir, p)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	defer v.Close()
	if v.Tightened() {
		a.warnf("the vault was readable by others. It is now 0600.")
	}
	replaced := slices.ContainsFunc(v.Accounts(), acct.SameIdentity)
	if err := v.Add(acct, *force); err != nil {
		if errors.Is(err, otp.ErrDuplicate) {
			err = &duplicateError{id: acct.ID()}
		}
		return a.fail(err, dir, cfg.Backend)
	}
	if err := v.Save(); err != nil {
		return a.fail(err, dir, cfg.Backend)
	}

	verb := "added"
	if replaced {
		verb = "replaced"
	}
	a.infof("%s %s.", verb, safeText(acct.ID()))
	// The first code confirms the secret was typed right. HOTP shows the code for the stored
	// counter without using it up; `code` increments before it prints (ADR 0001 D8).
	now := a.d.now()
	code, err := acct.Code(now)
	if err != nil {
		return a.fail(err, dir, cfg.Backend)
	}
	secs := 0
	if acct.Type == otp.TypeTOTP {
		secs = otp.SecondsRemaining(acct.Period, now)
	}
	fmt.Fprintln(a.stdout, a.codeLine(acct, code, secs))
	return ExitOK
}

// promptAccount builds the account from flags and prompts: issuer and account if their flags
// weren't given, then the secret, hidden.
func (a *app) promptAccount(ctx context.Context, set map[string]bool, issuer, account, typ, alg string, digits, period int, counter uint64) (otp.Account, error) {
	params := otp.Params{Digits: digits, Counter: counter}
	var err error
	if params.Type, err = otp.ParseType(typ); err != nil {
		return otp.Account{}, err
	}
	if params.Algorithm, err = otp.ParseAlgorithm(alg); err != nil {
		return otp.Account{}, err
	}
	switch params.Type {
	case otp.TypeTOTP:
		if set["counter"] {
			return otp.Account{}, usageErrorf("--counter is only for --type hotp")
		}
		params.Period = period
	case otp.TypeHOTP:
		if set["period"] {
			return otp.Account{}, usageErrorf("--period is only for --type totp")
		}
	}
	// Check the settings before any prompt, so a typo in a flag doesn't cost a typed secret.
	if err := params.Validate(); err != nil {
		return otp.Account{}, err
	}

	if !set["issuer"] {
		if issuer, err = a.askLine(ctx, labelIssuer); err != nil {
			return otp.Account{}, err
		}
	}
	if !set["account"] {
		if account, err = a.askLine(ctx, labelAccount); err != nil {
			return otp.Account{}, err
		}
	}
	acct := otp.Account{Issuer: strings.TrimSpace(issuer), Name: strings.TrimSpace(account), Params: params}
	if acct.Issuer == "" && acct.Name == "" {
		return otp.Account{}, usageErrorf("invalid account: issuer and account can't both be empty")
	}

	raw, err := a.d.prompt(ctx, labelSecret)
	if err != nil {
		if errors.Is(err, errNoTerminal) {
			return otp.Account{}, errNoSecretTerminal
		}
		return otp.Account{}, err
	}
	acct.Secret, err = otp.ParseSecret(string(raw))
	clear(raw)
	if err != nil {
		return otp.Account{}, err
	}
	return acct, nil
}

func (a *app) askLine(ctx context.Context, label string) (string, error) {
	s, err := a.d.promptLine(ctx, label)
	if errors.Is(err, errNoTerminal) {
		return "", errNoSecretTerminal
	}
	return s, err
}

// readURIAccount reads one otpauth:// URI from path, or stdin for "-". Nothing it returns quotes
// the input: errors name the source and what is wrong with it.
func (a *app) readURIAccount(path string) (otp.Account, error) {
	src := "stdin"
	var r io.Reader = a.d.stdin
	if path != "-" {
		if path == "" {
			return otp.Account{}, usageErrorf("--uri-file needs a file, or - for stdin")
		}
		src = safeText(path)
		f, err := os.Open(path)
		if err != nil {
			return otp.Account{}, usageErrorf("can't read %s", src)
		}
		defer f.Close()
		if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
			return otp.Account{}, usageErrorf("%s isn't a regular file", src)
		}
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxURIFile+1))
	defer clear(data)
	if err != nil {
		return otp.Account{}, usageErrorf("can't read %s", src)
	}
	if len(data) > maxURIFile {
		return otp.Account{}, usageErrorf("%s is larger than 1 MB", src)
	}
	var lines [][]byte
	for line := range bytes.Lines(data) {
		if len(bytes.TrimSpace(line)) > 0 {
			lines = append(lines, line)
		}
	}
	switch len(lines) {
	case 0:
		return otp.Account{}, usageErrorf("%s holds no otpauth:// URI", src)
	case 1:
	default:
		return otp.Account{}, usageErrorf("%s holds %d lines; add takes one URI. Use \"authcli import\" for several", src, len(lines))
	}
	return otp.ParseURI(string(lines[0]))
}
