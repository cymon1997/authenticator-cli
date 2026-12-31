package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/cymon1997/authenticator-cli/internal/keyprov"
	"github.com/cymon1997/authenticator-cli/internal/otp"
	"github.com/cymon1997/authenticator-cli/internal/vault"
)

// completeCommand is the hidden command the completion scripts call for values that live in the
// vault: `authcli __complete accounts|issuers|names|tags` (ENGINEERING.md §5.2).
const completeCommand = "__complete"

// completeTimeout bounds one Tab press: another authcli may hold the vault's lock, or the
// keychain may not answer. Tests shorten it.
var completeTimeout = 2 * time.Second

// cmdComplete prints one candidate per line. It runs on every Tab press, in the middle of the
// line the user is typing, so it never prompts and never prints an error: when it can't answer
// it prints nothing and exits 1, and the command itself reports the problem when it is run.
//
// Only a keychain vault is opened. A passphrase vault would need a prompt, and Argon2id's cost on
// every Tab. A vault whose files don't have the expected modes is left alone, because opening it
// would repair them and the warning about it would be lost.
func (a *app) cmdComplete(ctx context.Context, args []string) int {
	if len(args) != 1 {
		return ExitError
	}
	var values func(otp.Account) []string
	switch args[0] {
	case "accounts":
		values = func(acc otp.Account) []string { return []string{acc.ID()} }
	case "issuers":
		values = func(acc otp.Account) []string { return []string{acc.Issuer} }
	case "names":
		values = func(acc otp.Account) []string { return []string{acc.Name} }
	case "tags":
		values = func(acc otp.Account) []string { return acc.Tags }
	default:
		return ExitError
	}

	dir, err := a.dataDir()
	if err != nil {
		return ExitError
	}
	cfg, err := vault.ReadConfig(dir)
	if err != nil || cfg.Backend != keyprov.BackendKeychain {
		return ExitError
	}
	for _, s := range vault.Inspect(dir) {
		if s.Exists && !s.OK() {
			return ExitError
		}
	}
	ctx, cancel := context.WithTimeout(ctx, completeTimeout)
	defer cancel()
	v, err := vault.Open(ctx, dir, a.d.keychain())
	if err != nil {
		return ExitError
	}
	all := v.Accounts()
	v.Close()
	defer wipeAll(all)

	sortAccounts(all)
	var out []string
	for _, acc := range all {
		for _, s := range values(acc) {
			if completable(s) && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	for _, s := range out {
		fmt.Fprintln(a.stdout, s)
	}
	return ExitOK
}

// completable reports that s can be a word on the command line: not empty, not read as a flag,
// and nothing in it that would break the one-per-line output or the terminal.
func completable(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.HasPrefix(s, "-") && !strings.ContainsFunc(s, unicode.IsControl)
}
