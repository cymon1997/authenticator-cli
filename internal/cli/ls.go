package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

const lsUsage = `Usage: authcli ls [query] [--tag T] [--json]

Lists your accounts: issuer, account, type and tags, sorted by issuer then account. A query keeps
the accounts whose issuer, account or a tag contains it (any case). --tag keeps the accounts that
have that tag (repeat it to require several). --json prints the list as JSON for scripts.

Never shows a secret.
`

// lsEntry is one account in `ls --json` (ENGINEERING.md §5.2). It has no secret field by
// construction: the secret never leaves otp.Account on this path. Field order is the contract.
type lsEntry struct {
	Issuer    string   `json:"issuer"`
	Account   string   `json:"account"`
	Type      string   `json:"type"`
	Algorithm string   `json:"algorithm"`
	Digits    int      `json:"digits"`
	Period    int      `json:"period"`
	Counter   uint64   `json:"counter"`
	Tags      []string `json:"tags"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

func newLSEntry(a otp.Account) lsEntry {
	tags := slices.Clone(a.Tags)
	if tags == nil {
		tags = []string{}
	}
	return lsEntry{
		Issuer:    a.Issuer,
		Account:   a.Name,
		Type:      string(a.Type),
		Algorithm: string(a.Algorithm),
		Digits:    a.Digits,
		Period:    a.Period,
		Counter:   a.Counter,
		Tags:      tags,
		CreatedAt: a.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt: a.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

// cmdLS is `authcli ls` (F2; ENGINEERING.md §5.2, DESIGN.md §4–§5).
func (a *app) cmdLS(ctx context.Context, args []string) int {
	fs := newFlagSet("ls")
	var tags stringList
	fs.Var(&tags, "tag", "")
	asJSON := fs.Bool("json", false, "")
	pos, code, done := a.parseArgs(fs, args, lsUsage)
	if done {
		return code
	}
	if len(pos) > 1 {
		a.errorf("ls takes at most one query. Quote it if it has spaces.")
		return ExitError
	}
	query := ""
	if len(pos) == 1 {
		query = pos[0]
	}

	v, code, err := a.openVault(ctx)
	if err != nil {
		return code
	}
	all := v.Accounts()
	v.Close()
	defer wipeAll(all)

	matches := matchAll(all, query)
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		matches = slices.DeleteFunc(matches, func(acc otp.Account) bool { return !slices.Contains(acc.Tags, t) })
	}
	sortAccounts(matches)

	if len(matches) == 0 {
		switch {
		case len(all) == 0 && query == "" && len(tags) == 0:
			if *asJSON {
				fmt.Fprintln(a.stdout, "[]")
			} else {
				a.infof("no accounts yet. Add one with \"authcli add\".")
			}
			return ExitOK
		case query != "":
			return a.fail(&matchError{err: ErrNoMatch, query: query}, "", "")
		default:
			a.errorf("no account has the tag %q.", safeText(strings.Join(tags, ", ")))
			return ExitError
		}
	}

	if *asJSON {
		out := make([]lsEntry, len(matches))
		for i, acc := range matches {
			out[i] = newLSEntry(acc)
		}
		b, err := json.Marshal(out)
		if err != nil {
			return a.fail(fmt.Errorf("ls --json: %w", err), "", "")
		}
		fmt.Fprintf(a.stdout, "%s\n", b)
		return ExitOK
	}
	a.printList(matches)
	return ExitOK
}

// printList prints the List component (DESIGN.md §4–§5): a header in strong, two-space gaps,
// columns sized to their widest value, tags muted. If the table is wider than the terminal the
// account column is cut with "..."; the issuer never is.
func (a *app) printList(accounts []otp.Account) {
	header := []string{"ISSUER", "ACCOUNT", "TYPE", "TAGS"}
	rows := make([][]string, len(accounts))
	for i, acc := range accounts {
		rows[i] = []string{safeText(acc.Issuer), safeText(acc.Name), string(acc.Type), safeText(strings.Join(acc.Tags, ","))}
	}
	widths := make([]int, len(header))
	for c, h := range header {
		widths[c] = utf8.RuneCountInString(h)
		for _, r := range rows {
			widths[c] = max(widths[c], utf8.RuneCountInString(r[c]))
		}
	}
	const gap = 2
	total := widths[0] + widths[1] + widths[2] + widths[3] + gap*3
	if limit := a.d.width(); total > limit {
		widths[1] = max(widths[1]-(total-limit), len(header[1]))
	}

	on := a.colourOn(a.d.stdoutTTY)
	line := func(cells []string, style func(col int, s string) string) {
		var b strings.Builder
		for c, s := range cells {
			if c == 1 {
				s = cut(s, widths[1])
			}
			if c < len(cells)-1 {
				s += strings.Repeat(" ", widths[c]-utf8.RuneCountInString(s)+gap)
			}
			b.WriteString(style(c, s))
		}
		fmt.Fprintln(a.stdout, strings.TrimRight(b.String(), " "))
	}
	line(header, func(_ int, s string) string { return paint(on, sgrStrong, s) })
	for _, r := range rows {
		line(r, func(c int, s string) string {
			if c == 3 && s != "" {
				return paint(on, sgrMuted, s)
			}
			return s
		})
	}
}

// cut shortens s to n characters, ending in "..." when it had to cut.
func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// wipeAll zeroes the secrets of accounts copied out of the vault.
func wipeAll(accounts []otp.Account) {
	for i := range accounts {
		accounts[i].Secret.Wipe()
	}
}
