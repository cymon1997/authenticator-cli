package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

const renameUsage = `Usage: authcli rename <query> [--issuer S] [--account S]

Changes the issuer, the account name, or both, of exactly one account. Refuses if another account
already has the new issuer:account pair. The query is matched as in "authcli ls".
`

const tagUsage = `Usage: authcli tag <query> [--add T]... [--rm T]...

Adds or removes tags on exactly one account. Tags are lower case, 1 to 32 characters of a-z, 0-9,
_ and -. Repeat --add and --rm for several. The query is matched as in "authcli ls".
`

const rmUsage = `Usage: authcli rm <query> [-y|--yes]

Removes exactly one account, after asking you to confirm. --yes skips the question; without a
terminal to ask on, rm refuses unless --yes is given. The query is matched as in "authcli ls".

There is no undo: keep a backup ("authcli export -o FILE").
`

var (
	// errNameTaken: rename's new issuer:account pair belongs to another account (exit 1).
	errNameTaken = fmt.Errorf("new name taken: %w", otp.ErrDuplicate)
	// errNeedsConfirm: rm without --yes and no terminal to confirm on (exit 1).
	errNeedsConfirm = errors.New("confirmation needed")
	// errNotConfirmed: the confirmation was answered no (exit 1).
	errNotConfirmed = errors.New("not confirmed")
)

// accountError names the account an error is about, for describe's message.
type accountError struct {
	id  string
	err error
}

func (e *accountError) Error() string { return e.id + ": " + e.err.Error() }
func (e *accountError) Unwrap() error { return e.err }

// oneQuery checks a command got exactly one positional query.
func (a *app) oneQuery(cmd string, pos []string) (string, bool) {
	switch {
	case len(pos) == 0 || strings.TrimSpace(pos[0]) == "":
		a.errorf("%s needs a query. Run \"authcli %s --help\".", cmd, cmd)
		return "", false
	case len(pos) > 1:
		a.errorf("%s takes one query. Quote it if it has spaces.", cmd)
		return "", false
	}
	return pos[0], true
}

// cmdRename is `authcli rename` (F2; ENGINEERING.md §5.2).
func (a *app) cmdRename(ctx context.Context, args []string) int {
	fs := newFlagSet("rename")
	var issuer, account optString
	fs.Var(&issuer, "issuer", "")
	fs.Var(&account, "account", "")
	pos, code, done := a.parseArgs(fs, args, renameUsage)
	if done {
		return code
	}
	query, ok := a.oneQuery("rename", pos)
	if !ok {
		return ExitError
	}
	if !issuer.set && !account.set {
		a.errorf("rename needs --issuer, --account or both.")
		return ExitError
	}

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	defer v.Close()
	all := v.Accounts()
	defer wipeAll(all)
	acc, err := matchOne(all, query)
	if err != nil {
		return a.fail(err, "", "")
	}
	old := acc.ID()
	oldKey := acc.Key()
	if issuer.set {
		acc.Issuer = strings.TrimSpace(issuer.v)
	}
	if account.set {
		acc.Name = strings.TrimSpace(account.v)
	}
	if err := v.Update(oldKey, acc); err != nil {
		if errors.Is(err, otp.ErrDuplicate) {
			err = &accountError{id: acc.ID(), err: errNameTaken}
		}
		return a.fail(err, "", "")
	}
	if err := v.Save(); err != nil {
		return a.fail(err, v.Dir(), "")
	}
	a.infof("renamed %s to %s.", safeText(old), safeText(acc.ID()))
	return ExitOK
}

// cmdTag is `authcli tag` (F2; ENGINEERING.md §5.2).
func (a *app) cmdTag(ctx context.Context, args []string) int {
	fs := newFlagSet("tag")
	var add, rm stringList
	fs.Var(&add, "add", "")
	fs.Var(&rm, "rm", "")
	pos, code, done := a.parseArgs(fs, args, tagUsage)
	if done {
		return code
	}
	query, ok := a.oneQuery("tag", pos)
	if !ok {
		return ExitError
	}
	if len(add) == 0 && len(rm) == 0 {
		a.errorf("tag needs --add T or --rm T.")
		return ExitError
	}
	for i, t := range add {
		add[i] = strings.ToLower(strings.TrimSpace(t))
		if err := otp.ValidateTag(add[i]); err != nil {
			return a.fail(err, "", "")
		}
	}
	for i, t := range rm {
		rm[i] = strings.ToLower(strings.TrimSpace(t))
	}

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	defer v.Close()
	all := v.Accounts()
	defer wipeAll(all)
	acc, err := matchOne(all, query)
	if err != nil {
		return a.fail(err, "", "")
	}
	tags := slices.Clone(acc.Tags)
	tags = slices.DeleteFunc(tags, func(t string) bool { return slices.Contains(rm, t) })
	for _, t := range add {
		if !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	if slices.Equal(tags, acc.Tags) {
		a.infof("%s: tags unchanged (%s).", safeText(acc.ID()), showTags(tags))
		return ExitOK
	}
	acc.Tags = tags
	if err := v.Update(acc.Key(), acc); err != nil {
		return a.fail(err, "", "")
	}
	if err := v.Save(); err != nil {
		return a.fail(err, v.Dir(), "")
	}
	a.infof("%s: tags %s.", safeText(acc.ID()), showTags(tags))
	return ExitOK
}

func showTags(tags []string) string {
	if len(tags) == 0 {
		return "none"
	}
	return strings.Join(tags, ", ")
}

// cmdRm is `authcli rm` (F2; ENGINEERING.md §5.2, DESIGN.md §5 Confirmation).
func (a *app) cmdRm(ctx context.Context, args []string) int {
	fs := newFlagSet("rm")
	yes := fs.Bool("yes", false, "")
	fs.BoolVar(yes, "y", false, "")
	pos, code, done := a.parseArgs(fs, args, rmUsage)
	if done {
		return code
	}
	query, ok := a.oneQuery("rm", pos)
	if !ok {
		return ExitError
	}

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	// The lock is held through the question, so the account confirmed is the one removed.
	defer v.Close()
	all := v.Accounts()
	defer wipeAll(all)
	acc, err := matchOne(all, query)
	if err != nil {
		return a.fail(err, "", "")
	}
	if !*yes {
		answer, err := a.d.promptLine(ctx, fmt.Sprintf("Remove %s? [y/N] ", safeText(acc.ID())))
		switch {
		case errors.Is(err, errNoTerminal):
			return a.fail(errNeedsConfirm, "", "")
		case err != nil:
			return a.fail(err, "", "")
		}
		if ans := strings.ToLower(strings.TrimSpace(answer)); ans != "y" && ans != "yes" {
			return a.fail(&accountError{id: acc.ID(), err: errNotConfirmed}, "", "")
		}
	}
	if err := v.Remove(acc.Key()); err != nil {
		return a.fail(err, "", "")
	}
	if err := v.Save(); err != nil {
		return a.fail(err, v.Dir(), "")
	}
	a.infof("removed %s.", safeText(acc.ID()))
	return ExitOK
}

// optString is a string flag that knows whether it was given, so `--issuer ""` can clear it.
type optString struct {
	v   string
	set bool
}

func (o *optString) String() string     { return o.v }
func (o *optString) Set(s string) error { o.v, o.set = s, true; return nil }
