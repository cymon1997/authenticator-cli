package vault

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/cymon1997/authenticator-cli/internal/otp"
)

// randomSecret returns a fresh random secret: never a real account's (ENGINEERING.md §8).
func randomSecret(t testing.TB, n int) otp.Secret {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	s, err := otp.NewSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func totpAccount(t testing.TB, issuer, name string, tags ...string) otp.Account {
	t.Helper()
	return otp.Account{
		Issuer: issuer,
		Name:   name,
		Secret: randomSecret(t, 20),
		Params: otp.Params{Type: otp.TypeTOTP, Algorithm: otp.SHA256, Digits: 8, Period: 60},
		Tags:   tags,
	}
}

func hotpAccount(t testing.TB, issuer, name string, counter uint64) otp.Account {
	t.Helper()
	return otp.Account{
		Issuer: issuer,
		Name:   name,
		Secret: randomSecret(t, 32),
		Params: otp.Params{Type: otp.TypeHOTP, Algorithm: otp.SHA512, Digits: 7, Counter: counter},
	}
}

func randomKey(t testing.TB) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func fixedClock(t testing.TB, at time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}
