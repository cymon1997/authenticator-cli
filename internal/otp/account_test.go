package otp

import (
	"errors"
	"strings"
	"testing"
)

func validAccount(t testing.TB) Account {
	raw, _ := randomSeed(t, 20)
	return Account{Issuer: "Example", Name: "someone@example.com", Secret: mustSecret(t, raw), Params: DefaultParams(), Tags: []string{"work"}}
}

func TestAccountValidate(t *testing.T) {
	if err := validAccount(t).Validate(); err != nil {
		t.Fatalf("valid account: %v", err)
	}
	hotp := validAccount(t)
	hotp.Params = Params{Type: TypeHOTP, Algorithm: SHA512, Digits: 8, Counter: 42}
	if err := hotp.Validate(); err != nil {
		t.Fatalf("valid hotp: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Account)
		want   error
	}{
		{"no secret", func(a *Account) { a.Secret = Secret{} }, ErrInvalidSecret},
		{"type", func(a *Account) { a.Type = "TOTP" }, ErrInvalidType},
		{"algorithm", func(a *Account) { a.Algorithm = "sha1" }, ErrInvalidAlgorithm},
		{"digits 5", func(a *Account) { a.Digits = 5 }, ErrInvalidDigits},
		{"digits 9", func(a *Account) { a.Digits = 9 }, ErrInvalidDigits},
		{"period 14", func(a *Account) { a.Period = 14 }, ErrInvalidPeriod},
		{"period 121", func(a *Account) { a.Period = 121 }, ErrInvalidPeriod},
		{"totp counter", func(a *Account) { a.Counter = 1 }, ErrInvalidCounter},
		{"hotp period", func(a *Account) { a.Type = TypeHOTP }, ErrInvalidPeriod},
		{"both empty", func(a *Account) { a.Issuer, a.Name = " ", "" }, ErrInvalidAccount},
		{"issuer control", func(a *Account) { a.Issuer = "Ex\x1bample" }, ErrInvalidIssuer},
		{"account newline", func(a *Account) { a.Name = "a\nb" }, ErrInvalidAccount},
		{"account bad utf8", func(a *Account) { a.Name = "a\xffb" }, ErrInvalidAccount},
		{"issuer too long", func(a *Account) { a.Issuer = strings.Repeat("é", MaxLabelLength+1) }, ErrInvalidIssuer},
		{"tag upper", func(a *Account) { a.Tags = []string{"Work"} }, ErrInvalidTag},
		{"tag empty", func(a *Account) { a.Tags = []string{""} }, ErrInvalidTag},
		{"tag long", func(a *Account) { a.Tags = []string{strings.Repeat("a", MaxTagLength+1)} }, ErrInvalidTag},
	}
	for _, tt := range tests {
		a := validAccount(t)
		tt.mutate(&a)
		err := a.Validate()
		if !errors.Is(err, tt.want) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
		}
	}

	// Limits are inclusive, and unicode counts characters, not bytes.
	edge := validAccount(t)
	edge.Issuer, edge.Name = strings.Repeat("é", MaxLabelLength), ""
	edge.Digits, edge.Period, edge.Tags = 8, 120, []string{"a-b_9"}
	if err := edge.Validate(); err != nil {
		t.Errorf("edge values: %v", err)
	}
}

func TestAccountIdentity(t *testing.T) {
	a := Account{Issuer: " GitHub ", Name: "Someone@Example.com"}
	b := Account{Issuer: "github", Name: "someone@example.com "}
	if !a.SameIdentity(b) {
		t.Error("identity should ignore case and surrounding spaces")
	}
	if a.SameIdentity(Account{Issuer: "github", Name: "other"}) {
		t.Error("different accounts share an identity")
	}
	if got := (Account{Issuer: "GitHub", Name: "me"}).ID(); got != "GitHub:me" {
		t.Errorf("ID = %q", got)
	}
	if got := (Account{Name: "me"}).ID(); got != "me" {
		t.Errorf("ID without issuer = %q", got)
	}
}

func TestParseTypeAndAlgorithm(t *testing.T) {
	for in, want := range map[string]Type{"totp": TypeTOTP, "TOTP": TypeTOTP, "Hotp": TypeHOTP} {
		if got, err := ParseType(in); err != nil || got != want {
			t.Errorf("ParseType(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseType("motp"); !errors.Is(err, ErrInvalidType) {
		t.Errorf("ParseType(motp): %v", err)
	}
	for in, want := range map[string]Algorithm{"sha1": SHA1, "SHA256": SHA256, "Sha512": SHA512} {
		if got, err := ParseAlgorithm(in); err != nil || got != want {
			t.Errorf("ParseAlgorithm(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseAlgorithm("MD5"); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Errorf("ParseAlgorithm(MD5): %v", err)
	}
}
