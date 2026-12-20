package otp

import (
	"net/url"
	"strconv"
	"strings"
)

const uriScheme = "otpauth"

// ParseURI reads an otpauth:// URI (Google Authenticator's Key Uri Format):
//
//	otpauth://totp|hotp/<issuer>:<account>?secret=…&issuer=…&algorithm=…&digits=…&period=…&counter=…
//
// The label is URL-decoded and split at the first ":" (or "%3A"); spaces after the separator
// are dropped. The issuer parameter, when present, wins over the label's prefix. Missing
// parameters take the defaults (SHA1, 6 digits, 30 s, counter 0); unknown ones (image, …) are
// ignored. The result passes Account.Validate.
//
// Every failure is a *FieldError that unwraps to ErrInvalidURI or to the failing field's
// sentinel, and never contains the URI or any part of it.
func ParseURI(raw string) (Account, error) {
	raw = strings.TrimSpace(raw)
	// url.Parse's errors quote the whole input, so they are dropped, never wrapped.
	u, err := url.Parse(raw)
	if err != nil {
		return Account{}, uriErr("is not a valid URL")
	}
	if !strings.EqualFold(u.Scheme, uriScheme) {
		return Account{}, uriErr("must use the otpauth scheme")
	}
	if u.User != nil || u.Port() != "" || u.Opaque != "" || u.Fragment != "" {
		return Account{}, uriErr("has an unexpected part")
	}
	typ, err := ParseType(u.Host)
	if err != nil {
		return Account{}, err
	}

	issuer, name, err := parseLabel(u.EscapedPath())
	if err != nil {
		return Account{}, err
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Account{}, uriErr("has a malformed query")
	}
	get := func(key string) (string, bool, error) {
		v, ok := q[key]
		if !ok {
			return "", false, nil
		}
		if len(v) > 1 {
			return "", false, uriErr("repeats the " + key + " parameter")
		}
		return v[0], true, nil
	}

	a := Account{Params: Params{Type: typ, Algorithm: SHA1, Digits: DefaultDigits}}
	if typ == TypeTOTP {
		a.Period = DefaultPeriod
	}

	sec, ok, err := get("secret")
	if err != nil {
		return Account{}, err
	}
	if !ok {
		return Account{}, fieldErr(ErrInvalidSecret, "secret", "is missing")
	}
	if a.Secret, err = ParseSecret(sec); err != nil {
		return Account{}, err
	}

	if v, ok, err := get("issuer"); err != nil {
		return Account{}, err
	} else if ok && strings.TrimSpace(v) != "" {
		issuer = v
	}
	a.Issuer, a.Name = strings.TrimSpace(issuer), strings.TrimSpace(name)

	if v, ok, err := get("algorithm"); err != nil {
		return Account{}, err
	} else if ok {
		if a.Algorithm, err = ParseAlgorithm(v); err != nil {
			return Account{}, err
		}
	}
	if v, ok, err := get("digits"); err != nil {
		return Account{}, err
	} else if ok {
		if a.Digits, err = parseInt(v, ErrInvalidDigits, "digits"); err != nil {
			return Account{}, err
		}
	}
	if v, ok, err := get("period"); err != nil {
		return Account{}, err
	} else if ok && typ == TypeTOTP {
		if a.Period, err = parseInt(v, ErrInvalidPeriod, "period"); err != nil {
			return Account{}, err
		}
	}
	if v, ok, err := get("counter"); err != nil {
		return Account{}, err
	} else if ok && typ == TypeHOTP {
		c, perr := strconv.ParseUint(v, 10, 64)
		if perr != nil {
			return Account{}, fieldErr(ErrInvalidCounter, "counter", "must be a whole number")
		}
		a.Counter = c
	}

	if err := a.Validate(); err != nil {
		return Account{}, err
	}
	return a, nil
}

// FormatURI writes the account as an otpauth:// URI that ParseURI reads back to the same
// account (tags and timestamps aren't part of the format). Every parameter is written
// explicitly. The result contains the secret: it must never be printed (ENGINEERING.md §5.5).
func FormatURI(a Account) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	issuer, name := strings.TrimSpace(a.Issuer), strings.TrimSpace(a.Name)

	var label string
	switch {
	case issuer != "":
		label = escapeLabel(issuer) + ":" + escapeLabel(name)
	case strings.Contains(name, ":"):
		// A leading ":" keeps an issuer-less account containing ":" from being read as issuer:account.
		label = ":" + escapeLabel(name)
	default:
		label = escapeLabel(name)
	}

	var b strings.Builder
	b.WriteString(uriScheme + "://" + string(a.Type) + "/" + label)
	b.WriteString("?secret=" + a.Secret.Base32())
	if issuer != "" {
		b.WriteString("&issuer=" + escapeQuery(issuer))
	}
	b.WriteString("&algorithm=" + string(a.Algorithm))
	b.WriteString("&digits=" + strconv.Itoa(a.Digits))
	if a.Type == TypeTOTP {
		b.WriteString("&period=" + strconv.Itoa(a.Period))
	} else {
		b.WriteString("&counter=" + strconv.FormatUint(a.Counter, 10))
	}
	return b.String(), nil
}

// parseLabel splits the escaped path "/<issuer>:<account>" at the first literal ":", or
// failing that the first "%3A", then URL-decodes each side.
func parseLabel(escaped string) (issuer, name string, err error) {
	escaped = strings.TrimPrefix(escaped, "/")
	if strings.Contains(escaped, "/") {
		return "", "", uriErr("has a \"/\" in the label")
	}
	pre, post, found := strings.Cut(escaped, ":")
	if !found {
		if i := strings.Index(strings.ToUpper(escaped), "%3A"); i >= 0 {
			pre, post, found = escaped[:i], escaped[i+3:], true
		}
	}
	if !found {
		pre, post = "", escaped
	}
	if issuer, err = url.PathUnescape(pre); err != nil {
		return "", "", uriErr("has a malformed label")
	}
	if name, err = url.PathUnescape(post); err != nil {
		return "", "", uriErr("has a malformed label")
	}
	return issuer, name, nil
}

// escapeLabel percent-encodes a label part, including ":" so only the separator stays literal.
func escapeLabel(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
}

// escapeQuery percent-encodes a query value with %20 for spaces, which every authenticator reads.
func escapeQuery(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func parseInt(v string, sentinel error, field string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fieldErr(sentinel, field, "must be a whole number")
	}
	return n, nil
}

func uriErr(reason string) *FieldError { return fieldErr(ErrInvalidURI, "otpauth URI", reason) }
