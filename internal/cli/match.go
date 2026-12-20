package cli

import (
	"errors"
	"slices"
	"strings"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

var (
	// ErrAmbiguous: a query matched several accounts and none of them exactly (exit 2).
	ErrAmbiguous = errors.New("ambiguous query")
	// ErrNoMatch: a query matched no account (exit 1).
	ErrNoMatch = errors.New("no match")
)

// matchError carries the query, and for ErrAmbiguous the matches, to describe's message. It
// holds issuer:account labels only, never a secret.
type matchError struct {
	err     error // ErrAmbiguous or ErrNoMatch
	query   string
	matches []string
}

func (e *matchError) Error() string { return e.err.Error() + ": " + e.query }
func (e *matchError) Unwrap() error { return e.err }

// matchAll returns the accounts a query selects (ENGINEERING.md §5.2 "Matching a <query>", steps
// 1 and 2): the account whose issuer:account equals the query, else every account whose issuer,
// account or a tag contains it, case-insensitively. An empty query selects every account.
func matchAll(accounts []otp.Account, query string) []otp.Account {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return slices.Clone(accounts)
	}
	for _, a := range accounts {
		if strings.ToLower(a.ID()) == q || a.Key() == q {
			return []otp.Account{a}
		}
	}
	var out []otp.Account
	for _, a := range accounts {
		if contains(a.Issuer, q) || contains(a.Name, q) || slices.ContainsFunc(a.Tags, func(t string) bool { return contains(t, q) }) {
			out = append(out, a)
		}
	}
	return out
}

// matchOne resolves a query to exactly one account (step 3): one match is it; of several, the
// only one whose issuer or account equals the query is it; otherwise ErrAmbiguous. None is
// ErrNoMatch. Both come back as a *matchError.
func matchOne(accounts []otp.Account, query string) (otp.Account, error) {
	matches := matchAll(accounts, query)
	switch len(matches) {
	case 0:
		return otp.Account{}, &matchError{err: ErrNoMatch, query: query}
	case 1:
		return matches[0], nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var exact []otp.Account
	for _, a := range matches {
		if equalFold(a.Issuer, q) || equalFold(a.Name, q) {
			exact = append(exact, a)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	sortAccounts(matches)
	ids := make([]string, len(matches))
	for i, a := range matches {
		ids[i] = a.ID()
	}
	return otp.Account{}, &matchError{err: ErrAmbiguous, query: query, matches: ids}
}

func contains(s, lowerQuery string) bool {
	return strings.Contains(strings.ToLower(s), lowerQuery)
}

func equalFold(s, lowerQuery string) bool {
	return strings.ToLower(strings.TrimSpace(s)) == lowerQuery
}

// sortAccounts orders by issuer, then account, case-insensitively (DESIGN.md §5, List).
func sortAccounts(accounts []otp.Account) {
	slices.SortStableFunc(accounts, func(x, y otp.Account) int {
		if c := strings.Compare(strings.ToLower(x.Issuer), strings.ToLower(y.Issuer)); c != 0 {
			return c
		}
		return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
	})
}
