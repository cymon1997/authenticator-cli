package otp

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Type is the OTP kind.
type Type string

// The two OTP kinds.
const (
	TypeTOTP Type = "totp"
	TypeHOTP Type = "hotp"
)

// Algorithm is the HMAC hash.
type Algorithm string

// The supported HMAC hashes.
const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
	SHA512 Algorithm = "SHA512"
)

// Parameter bounds and defaults (ENGINEERING.md §5.2, §5.4).
const (
	MinDigits      = 6
	MaxDigits      = 8
	DefaultDigits  = 6
	MinPeriod      = 15
	MaxPeriod      = 120
	DefaultPeriod  = 30
	MaxLabelLength = 128 // issuer and account, in characters
	MaxTagLength   = 32
)

// Params are how an account's codes are generated.
type Params struct {
	Type      Type
	Algorithm Algorithm
	Digits    int
	Period    int    // seconds; TOTP only, 0 for HOTP
	Counter   uint64 // HOTP only, 0 for TOTP
}

// DefaultParams is a 6-digit, 30-second SHA1 TOTP: what nearly every service issues.
func DefaultParams() Params {
	return Params{Type: TypeTOTP, Algorithm: SHA1, Digits: DefaultDigits, Period: DefaultPeriod}
}

// Account is one entry in the vault. Identity is the (Issuer, Name) pair, compared
// case-insensitively after trimming spaces.
type Account struct {
	Issuer string
	Name   string // the account part of issuer:account, e.g. an email address
	Secret Secret
	Params
	Tags      []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ID is the account's display identifier, "issuer:account" (just "account" with no issuer).
func (a Account) ID() string {
	if a.Issuer == "" {
		return a.Name
	}
	return a.Issuer + ":" + a.Name
}

// Key is the normalised identity used to detect duplicates: lower-cased, trimmed issuer and
// account joined by ":".
func (a Account) Key() string {
	return strings.ToLower(strings.TrimSpace(a.Issuer)) + ":" + strings.ToLower(strings.TrimSpace(a.Name))
}

// SameIdentity reports whether a and b are the same issuer:account pair.
func (a Account) SameIdentity(b Account) bool { return a.Key() == b.Key() }

// ParseType accepts "totp" or "hotp" in any case.
func ParseType(s string) (Type, error) {
	switch t := Type(strings.ToLower(s)); t {
	case TypeTOTP, TypeHOTP:
		return t, nil
	}
	return "", fieldErr(ErrInvalidType, "type", "must be totp or hotp")
}

// ParseAlgorithm accepts SHA1, SHA256 or SHA512 in any case.
func ParseAlgorithm(s string) (Algorithm, error) {
	switch a := Algorithm(strings.ToUpper(s)); a {
	case SHA1, SHA256, SHA512:
		return a, nil
	}
	return "", fieldErr(ErrInvalidAlgorithm, "algorithm", "must be SHA1, SHA256 or SHA512")
}

// Validate checks the parameters against ENGINEERING.md §5.4.
func (p Params) Validate() error {
	if p.Type != TypeTOTP && p.Type != TypeHOTP {
		return fieldErr(ErrInvalidType, "type", "must be totp or hotp")
	}
	if p.Algorithm != SHA1 && p.Algorithm != SHA256 && p.Algorithm != SHA512 {
		return fieldErr(ErrInvalidAlgorithm, "algorithm", "must be SHA1, SHA256 or SHA512")
	}
	if err := validateDigits(p.Digits); err != nil {
		return err
	}
	switch p.Type {
	case TypeTOTP:
		if err := validatePeriod(p.Period); err != nil {
			return err
		}
		if p.Counter != 0 {
			return fieldErr(ErrInvalidCounter, "counter", "must be 0 for totp")
		}
	case TypeHOTP:
		if p.Period != 0 {
			return fieldErr(ErrInvalidPeriod, "period", "must be 0 for hotp")
		}
	}
	return nil
}

// Validate checks every field of the account: the same rules on every path (add, import,
// import-backup, vault open).
func (a Account) Validate() error {
	if a.Secret.Len() < MinSecretBytes || a.Secret.Len() > MaxSecretBytes {
		return fieldErr(ErrInvalidSecret, "secret", fmt.Sprintf("must decode to %d to %d bytes", MinSecretBytes, MaxSecretBytes))
	}
	if err := a.Params.Validate(); err != nil {
		return err
	}
	if err := validateLabel(ErrInvalidIssuer, "issuer", a.Issuer); err != nil {
		return err
	}
	if err := validateLabel(ErrInvalidAccount, "account", a.Name); err != nil {
		return err
	}
	if strings.TrimSpace(a.Issuer) == "" && strings.TrimSpace(a.Name) == "" {
		return fieldErr(ErrInvalidAccount, "account", "issuer and account can't both be empty")
	}
	for _, t := range a.Tags {
		if err := ValidateTag(t); err != nil {
			return err
		}
	}
	return nil
}

// ValidateTag checks one tag: lower case [a-z0-9_-], 1 to 32 characters.
func ValidateTag(t string) error {
	if t == "" || len(t) > MaxTagLength {
		return fieldErr(ErrInvalidTag, "tag", fmt.Sprintf("must be 1 to %d characters", MaxTagLength))
	}
	for _, r := range t {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return fieldErr(ErrInvalidTag, "tag", "may only use a-z, 0-9, _ and -")
		}
	}
	return nil
}

func validateDigits(d int) error {
	if d < MinDigits || d > MaxDigits {
		return fieldErr(ErrInvalidDigits, "digits", fmt.Sprintf("must be %d to %d", MinDigits, MaxDigits))
	}
	return nil
}

func validatePeriod(p int) error {
	if p < MinPeriod || p > MaxPeriod {
		return fieldErr(ErrInvalidPeriod, "period", fmt.Sprintf("must be %d to %d seconds", MinPeriod, MaxPeriod))
	}
	return nil
}

func validateLabel(sentinel error, field, s string) error {
	if !utf8.ValidString(s) {
		return fieldErr(sentinel, field, "is not valid UTF-8")
	}
	if utf8.RuneCountInString(s) > MaxLabelLength {
		return fieldErr(sentinel, field, fmt.Sprintf("must be at most %d characters", MaxLabelLength))
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fieldErr(sentinel, field, "must not contain control characters")
		}
	}
	return nil
}
