package otp

import (
	"errors"
	"testing"
	"time"
)

// RFC test keys: public test values from the RFCs, not secrets.
var (
	rfcSeed20 = []byte("12345678901234567890")
	rfcSeed32 = []byte("12345678901234567890123456789012")
	rfcSeed64 = []byte("1234567890123456789012345678901234567890123456789012345678901234")
)

func mustSecret(t testing.TB, raw []byte) Secret {
	t.Helper()
	s, err := NewSecret(raw)
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	return s
}

// RFC 4226 Appendix D: HOTP, SHA1, 6 digits, counters 0 to 9.
func TestHOTP_RFC4226AppendixD(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	sec := mustSecret(t, rfcSeed20)
	for counter, w := range want {
		got, err := HOTP(sec, SHA1, 6, uint64(counter))
		if err != nil {
			t.Fatalf("counter %d: %v", counter, err)
		}
		if got != w {
			t.Errorf("counter %d: got %s, want %s", counter, got, w)
		}
	}
}

// RFC 6238 Appendix B: TOTP, 8 digits, 30 s step, T0 = 0, every listed time, all three algorithms.
func TestTOTP_RFC6238AppendixB(t *testing.T) {
	tests := []struct {
		unix int64
		alg  Algorithm
		want string
	}{
		{59, SHA1, "94287082"}, {59, SHA256, "46119246"}, {59, SHA512, "90693936"},
		{1111111109, SHA1, "07081804"}, {1111111109, SHA256, "68084774"}, {1111111109, SHA512, "25091201"},
		{1111111111, SHA1, "14050471"}, {1111111111, SHA256, "67062674"}, {1111111111, SHA512, "99943326"},
		{1234567890, SHA1, "89005924"}, {1234567890, SHA256, "91819424"}, {1234567890, SHA512, "93441116"},
		{2000000000, SHA1, "69279037"}, {2000000000, SHA256, "90698825"}, {2000000000, SHA512, "38618901"},
		{20000000000, SHA1, "65353130"}, {20000000000, SHA256, "77737706"}, {20000000000, SHA512, "47863826"},
	}
	seeds := map[Algorithm]Secret{
		SHA1:   mustSecret(t, rfcSeed20),
		SHA256: mustSecret(t, rfcSeed32),
		SHA512: mustSecret(t, rfcSeed64),
	}
	for _, tt := range tests {
		now := time.Unix(tt.unix, 0).UTC()
		got, err := TOTP(seeds[tt.alg], tt.alg, 8, 30, now)
		if err != nil {
			t.Fatalf("%d %s: %v", tt.unix, tt.alg, err)
		}
		if got != tt.want {
			t.Errorf("%d %s: got %s, want %s", tt.unix, tt.alg, got, tt.want)
		}
		// The same vector through Account.Code.
		a := Account{Name: "rfc", Secret: seeds[tt.alg], Params: Params{Type: TypeTOTP, Algorithm: tt.alg, Digits: 8, Period: 30}}
		if got, err := a.Code(now); err != nil || got != tt.want {
			t.Errorf("Account.Code %d %s: got %s, %v; want %s", tt.unix, tt.alg, got, err, tt.want)
		}
	}
}

// 6 and 7 digits are the low digits of the 8-digit code (the truncation is mod 10^d).
func TestTOTP_DigitsAreSuffixes(t *testing.T) {
	sec := mustSecret(t, rfcSeed20)
	now := time.Unix(1111111109, 0)
	for d, want := range map[int]string{6: "081804", 7: "7081804", 8: "07081804"} {
		got, err := TOTP(sec, SHA1, d, 30, now)
		if err != nil || got != want {
			t.Errorf("digits %d: got %q, %v; want %q", d, got, err, want)
		}
	}
}

func TestTOTP_Period(t *testing.T) {
	sec := mustSecret(t, rfcSeed20)
	// With a 60 s period, time 1111111109 is step 18518518; HOTP at that counter must agree.
	want, _ := HOTP(sec, SHA1, 6, 1111111109/60)
	got, err := TOTP(sec, SHA1, 6, 60, time.Unix(1111111109, 0))
	if err != nil || got != want {
		t.Errorf("period 60: got %q, %v; want %q", got, err, want)
	}
	// Codes are stable inside a step and change at its edge.
	a, _ := TOTP(sec, SHA1, 6, 30, time.Unix(60, 0))
	b, _ := TOTP(sec, SHA1, 6, 30, time.Unix(89, 999))
	c, _ := TOTP(sec, SHA1, 6, 30, time.Unix(90, 0))
	if a != b || a == c {
		t.Errorf("step boundary: %s %s %s", a, b, c)
	}
}

func TestSecondsRemaining(t *testing.T) {
	tests := []struct {
		period int
		unix   int64
		want   int
	}{
		{30, 0, 30}, {30, 1, 29}, {30, 29, 1}, {30, 30, 30}, {30, 59, 1},
		{60, 1111111109, 31}, {15, 1234567890, 15}, {0, 100, 0},
	}
	for _, tt := range tests {
		if got := SecondsRemaining(tt.period, time.Unix(tt.unix, 0)); got != tt.want {
			t.Errorf("SecondsRemaining(%d, %d) = %d, want %d", tt.period, tt.unix, got, tt.want)
		}
	}
}

func TestAccountCode_HOTPUsesStoredCounter(t *testing.T) {
	a := Account{Name: "rfc", Secret: mustSecret(t, rfcSeed20), Params: Params{Type: TypeHOTP, Algorithm: SHA1, Digits: 6, Counter: 7}}
	got, err := a.Code(time.Now())
	if err != nil || got != "162583" {
		t.Errorf("got %q, %v; want 162583", got, err)
	}
}

func TestCode_Errors(t *testing.T) {
	sec := mustSecret(t, rfcSeed20)
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"zero secret", func() error { _, e := HOTP(Secret{}, SHA1, 6, 0); return e }(), ErrInvalidSecret},
		{"5 digits", func() error { _, e := HOTP(sec, SHA1, 5, 0); return e }(), ErrInvalidDigits},
		{"9 digits", func() error { _, e := HOTP(sec, SHA1, 9, 0); return e }(), ErrInvalidDigits},
		{"MD5", func() error { _, e := HOTP(sec, "MD5", 6, 0); return e }(), ErrInvalidAlgorithm},
		{"period 0", func() error { _, e := TOTP(sec, SHA1, 6, 0, time.Now()); return e }(), ErrInvalidPeriod},
		{"before 1970", func() error { _, e := TOTP(sec, SHA1, 6, 30, time.Unix(-1, 0)); return e }(), ErrInvalidTime},
		{"bad type", func() error {
			_, e := Account{Secret: sec, Params: Params{Type: "x", Algorithm: SHA1, Digits: 6}}.Code(time.Now())
			return e
		}(), ErrInvalidType},
		{"totp period out of range", func() error {
			_, e := Account{Secret: sec, Params: Params{Type: TypeTOTP, Algorithm: SHA1, Digits: 6, Period: 5}}.Code(time.Now())
			return e
		}(), ErrInvalidPeriod},
	}
	for _, tt := range tests {
		if !errors.Is(tt.err, tt.want) || !errors.Is(tt.err, ErrInvalid) {
			t.Errorf("%s: got %v, want %v", tt.name, tt.err, tt.want)
		}
	}
}
